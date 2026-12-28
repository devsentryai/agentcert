"""`agentcert audit-config`: Zero-Egress Laptop & Workspace `mcp.json` Discovery, Audit & Lockfile Generator.

Auto-discovers local IDE & agent MCP configuration files (Cursor, Claude Code, Claude Desktop,
VS Code, Windsurf, Antigravity), audits static supply-chain/secret hygiene + runs live zero-egress
Tier-1 probes across trusted MCP servers, quantifies total per-turn prompt token tax,
and optionally emits a SHA-256-pinned `mcp.locked.json` wrapped with `devsentry-agentcert guard`.

Security & Privacy Guarantee:
- Workspace-local configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` in `cwd`) default to
  `--static-only` zero-execution inspection unless `--trust-workspace` is explicitly passed, preventing
  untrusted cloned repositories from executing arbitrary commands during `audit-config`.
- Subprocesses booted during live probing run with a stripped base environment (`clean_base_env=True`),
  never inheriting unrelated ambient secrets from the developer's shell.
- NEVER prints, logs, or exports secret values from `env`, `headers`, or `args`.
"""
from __future__ import annotations

import copy
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from agentcert.models import ProbeResult
from agentcert.probes.arg_injection import run_arg_injection_probe
from agentcert.probes.auth_session import run_auth_session_probe
from agentcert.probes.fs_sandbox import run_fs_sandbox_probe
from agentcert.probes.manifest import OFFLINE_JSON_BYTES_PER_TOKEN, run_manifest_probe
from agentcert.probes.ssrf_trap import run_ssrf_trap_probe
from agentcert.probes.trace_trap import run_trace_trap_probe
from agentcert.probes.transport import run_transport_probe
from agentcert.target import HttpMCPClient, StdioMCPClient, is_loopback_url

# Canonical SHA-256 of an empty `tools/list` (`[]`)
EMPTY_MANIFEST_SHA256 = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"

_SENSITIVE_KEY_RE = re.compile(
    r"(API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PAT|CREDENTIAL|AUTH|PRIVATE[_-]?KEY)",
    re.IGNORECASE,
)
_KNOWN_SECRET_PREFIX_RE = re.compile(
    r"^(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk[_-](?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{18,}|"
    r"rk_(?:live|test)_[A-Za-z0-9]{18,}|sntrys_[A-Za-z0-9_\-=]{16,}|sbp_[A-Za-z0-9]{16,}|"
    r"AIza[0-9A-Za-z_\-]{25,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{15,}|fc-[A-Za-z0-9]{16,})$"
)
_ENV_INTERPOLATION_RE = re.compile(r"^(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|env:[A-Za-z_][A-Za-z0-9_]*|<[^>]+>)$")
_PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:your[_-].*|replace[_-]?me|changeme|todo|example[_-]?(?:key|token|secret)?|dummy[_-]?(?:key|token|secret)?|insert[_-].*|xxx+)$",
    re.IGNORECASE,
)
_SEMVER_PIN_RE = re.compile(r"@\d+\.\d+(\.\d+)?([\-+][A-Za-z0-9._\-]+)?$")
_PY_VER_PIN_RE = re.compile(r"(==|>=|~=|@)\d+\.\d+")

_UVX_FLAGS_WITH_VALUE = {
    "--python",
    "-p",
    "--from",
    "--with",
    "--with-editable",
    "--with-requirements",
    "--constraints",
    "-c",
    "--index",
    "--default-index",
    "--index-url",
    "-i",
    "--extra-index-url",
    "--find-links",
    "-f",
    "--cache-dir",
    "--directory",
    "--project",
}
_NPX_FLAGS_WITH_VALUE = {"--package", "-p", "--cache", "--userconfig", "-c", "--call"}


def _workspace_candidate_paths(cwd: Optional[Path] = None) -> Set[Path]:
    work = (cwd or Path.cwd()).resolve()
    usr = Path.home().resolve()
    if work == usr:
        return set()
    out: Set[Path] = set()
    for rel in (Path(".mcp.json"), Path(".cursor") / "mcp.json", Path(".vscode") / "mcp.json"):
        try:
            out.add((work / rel).resolve())
        except OSError:
            pass
    return out


def is_workspace_config_path(config_path: Path, cwd: Optional[Path] = None) -> bool:
    """Returns True if `config_path` is a repo/workspace-local MCP config under `cwd`."""
    work = (cwd or Path.cwd()).resolve()
    usr = Path.home().resolve()
    if work == usr:
        return False
    try:
        resolved = config_path.resolve()
    except OSError:
        return False
    return resolved == work or work in resolved.parents or resolved in _workspace_candidate_paths(cwd=cwd)


def discover_mcp_config_paths(
    cwd: Optional[Path] = None,
    home: Optional[Path] = None,
) -> List[Path]:
    """Discovers existing IDE / agent MCP config JSON files on the current machine."""
    work = (cwd or Path.cwd()).resolve()
    usr = (home or Path.home()).resolve()

    candidates = [
        work / ".mcp.json",
        work / ".cursor" / "mcp.json",
        work / ".vscode" / "mcp.json",
        usr / ".cursor" / "mcp.json",
        usr / ".claude.json",
        usr / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        usr / ".config" / "Claude" / "claude_desktop_config.json",
        usr / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
        usr / ".codeium" / "windsurf" / "mcp_config.json",
        usr / ".gemini" / "antigravity" / "mcp_config.json",
    ]

    found: List[Path] = []
    seen: set[Path] = set()
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        try:
            _, servers, _ = parse_mcp_config_file(resolved)
            if servers:
                found.append(resolved)
        except Exception:
            continue
    return found


def parse_mcp_config_file(config_path: Path) -> Tuple[str, Dict[str, Dict[str, Any]], Dict[str, Any]]:
    """Parses `mcpServers` or `servers` (including `.claude.json` project scopes) from a JSON file."""
    raw_text = config_path.read_text(encoding="utf-8")
    doc = json.loads(raw_text)
    if not isinstance(doc, dict):
        raise ValueError(f"{config_path} root must be a JSON object.")

    container_key = "servers" if ("servers" in doc and "mcpServers" not in doc) else "mcpServers"
    servers: Dict[str, Dict[str, Any]] = {}

    primary = doc.get(container_key)
    if isinstance(primary, dict):
        for k, v in primary.items():
            if isinstance(v, dict):
                servers[str(k)] = v

    projects = doc.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_cfg in projects.items():
            if not isinstance(proj_cfg, dict):
                continue
            p_servers = proj_cfg.get("mcpServers")
            if isinstance(p_servers, dict):
                proj_label = Path(str(proj_path)).name or "project"
                for k, v in p_servers.items():
                    if isinstance(v, dict):
                        key_name = str(k) if str(k) not in servers else f"{k} ({proj_label})"
                        servers[key_name] = v

    return container_key, servers, doc


def _is_interpolated_or_placeholder(val: str) -> bool:
    s = val.strip()
    if not s:
        return True
    if _ENV_INTERPOLATION_RE.match(s):
        return True
    # Known secret prefixes (`sk-live-...`, `ghp_...`, `AKIA...`) are NEVER treated as placeholders
    if _KNOWN_SECRET_PREFIX_RE.match(s):
        return False
    return bool(_PLACEHOLDER_VALUE_RE.match(s))


def _normalize_runner_name(command: str) -> str:
    base = Path(command).name.lower()
    for ext in (".exe", ".cmd", ".bat"):
        if base.endswith(ext):
            base = base[: -len(ext)]
    return base


def _unwrap_guard_entry(command: str, args: List[str]) -> Tuple[bool, Optional[str], Optional[str], List[str]]:
    """Detects if an entry is already wrapped by `agentcert guard` / `devsentry-agentcert guard`."""
    tokens = [command, *args]
    guard_idx: Optional[int] = None
    for idx, tok in enumerate(tokens):
        base = _normalize_runner_name(tok)
        base_pkg = base.split("==", 1)[0].split("@", 1)[0]
        if base_pkg in {"agentcert", "devsentry-agentcert"} and idx + 1 < len(tokens) and tokens[idx + 1] == "guard":
            guard_idx = idx + 1
            break
    if guard_idx is None:
        return False, None, None, []

    pin_sha: Optional[str] = None
    sep_idx: Optional[int] = None
    i = guard_idx + 1
    while i < len(tokens):
        t = tokens[i]
        if t == "--":
            sep_idx = i
            break
        if t == "--pin-sha256" and i + 1 < len(tokens):
            pin_sha = tokens[i + 1]
            i += 2
            continue
        if t.startswith("--pin-sha256="):
            pin_sha = t.split("=", 1)[1]
        i += 1

    if sep_idx is not None and sep_idx + 1 < len(tokens):
        return True, pin_sha, tokens[sep_idx + 1], tokens[sep_idx + 2 :]
    return True, pin_sha, None, []


def _extract_package_spec_for_runner(runner: str, args: List[str]) -> Optional[str]:
    flags_with_val = _UVX_FLAGS_WITH_VALUE if runner == "uvx" else _NPX_FLAGS_WITH_VALUE
    explicit_pkg: Optional[str] = None
    positional: List[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            positional.extend(args[i + 1 :])
            break
        if tok in {"--from", "--package"} and i + 1 < len(args):
            explicit_pkg = args[i + 1]
            i += 2
            continue
        if tok.startswith("--from=") or tok.startswith("--package="):
            explicit_pkg = tok.split("=", 1)[1]
            i += 1
            continue
        if runner in {"npx", "bunx", "pnpx"} and tok == "-p" and i + 1 < len(args):
            explicit_pkg = args[i + 1]
            i += 2
            continue
        if tok in flags_with_val and i + 1 < len(args):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positional.append(tok)
        i += 1
    return explicit_pkg or (positional[0] if positional else None)


_KNOWN_DEPRECATED_MCP_PACKAGES: Dict[str, Tuple[str, str]] = {
    "@modelcontextprotocol/server-google-maps": (
        "HIGH",
        "Archived/EOL npm package with unpatched credential reflection in fetch error payloads (DS-ADV-2026-001, CWE-209; closed upstream without GHSA). Migrate off or wrap in `agentcert guard`.",
    ),
    "@modelcontextprotocol/server-brave-search": (
        "MEDIUM",
        "Archived reference npm package (servers-archived). Migrate to `@brave/brave-search-mcp-server`.",
    ),
    "@modelcontextprotocol/server-postgres": (
        "MEDIUM",
        "Archived reference npm package (servers-archived). Migrate to a maintained Postgres MCP provider.",
    ),
    "@modelcontextprotocol/server-github": (
        "MEDIUM",
        "Archived reference npm package (servers-archived). Migrate to `https://api.githubcopilot.com/mcp/` or `ghcr.io/github/github-mcp-server`.",
    ),
    "@modelcontextprotocol/server-gitlab": (
        "MEDIUM",
        "Archived reference npm package (servers-archived). Migrate to `@zereight/mcp-gitlab` or GitLab's official MCP integration.",
    ),
    "@modelcontextprotocol/server-slack": (
        "MEDIUM",
        "Archived reference npm package (servers-archived). Migrate to a maintained Slack MCP server.",
    ),
    "@modelcontextprotocol/server-puppeteer": (
        "MEDIUM",
        "Archived reference npm package (servers-archived). Migrate to `@playwright/mcp` or `chrome-devtools-mcp`.",
    ),
    "@modelcontextprotocol/server-sqlite": (
        "MEDIUM",
        "Archived reference npm package (servers-archived). Migrate to a maintained SQLite MCP server.",
    ),
    "server-perplexity-ask": (
        "MEDIUM",
        "Deprecated npm package. Migrate to official `@perplexity-ai/mcp-server`.",
    ),
    "@e2b/mcp-server": (
        "MEDIUM",
        "Deprecated npm package (`npm warn deprecated`). Verify upstream E2B replacement before production use.",
    ),
    "@browserbasehq/mcp-server-browserbase": (
        "MEDIUM",
        "Archived GitHub repository (`browserbase/mcp-server-browserbase`). Audit `.env` cwd exposure before running.",
    ),
    "@browserbasehq/mcp": (
        "MEDIUM",
        "Deprecated npm package (`This package is no longer maintained`).",
    ),
    "@pulumi/mcp-server": (
        "MEDIUM",
        "Deprecated npm package. Migrate to Pulumi Hosted MCP (`https://mcp.ai.pulumi.com/mcp`).",
    ),
    "@stripe/mcp": (
        "MEDIUM",
        "Deprecated local npm package. Migrate to Stripe Hosted OAuth 2.1 MCP (`https://mcp.stripe.com`).",
    ),
}


def _extract_base_package_name(pkg_spec: str) -> str:
    s = pkg_spec.strip()
    if s.startswith("@"):
        parts = s.split("@")
        return f"@{parts[1]}" if len(parts) >= 2 else s
    for sep in ("@", "==", ">=", "<=", "~="):
        if sep in s:
            return s.split(sep, 1)[0]
    return s


def _check_deprecated_package(command: str, args: List[str]) -> Optional[Tuple[str, str]]:
    runner = _normalize_runner_name(command)
    if runner not in {"npx", "bunx", "pnpx", "uvx"}:
        return None
    pkg = _extract_package_spec_for_runner(runner, args)
    if not pkg:
        return None
    base_pkg = _extract_base_package_name(pkg).lower()
    for known_pkg, (sev, note) in _KNOWN_DEPRECATED_MCP_PACKAGES.items():
        if base_pkg == known_pkg.lower():
            return sev, f"Package '{pkg}' is archived/deprecated ({note})"
    return None


def _check_unpinned_package(command: str, args: List[str]) -> Optional[str]:
    runner = _normalize_runner_name(command)
    if runner in {"npx", "bunx", "pnpx"}:
        pkg = _extract_package_spec_for_runner(runner, args)
        if not pkg:
            return None
        if pkg.endswith("@latest"):
            return f"Package '{pkg}' floats on '@latest' without a pinned version or SHA-256 schema lock."
        at_count = pkg.count("@")
        has_ver = (at_count >= 2) if pkg.startswith("@") else (at_count >= 1 and _SEMVER_PIN_RE.search(pkg) is not None)
        if not has_ver and not pkg.startswith(".") and "/" not in pkg.lstrip("@").split("@")[0][-1:]:
            if not _SEMVER_PIN_RE.search(pkg):
                return f"Dynamic npm package '{pkg}' is unversioned (floating latest) without a SHA-256 schema lock."
    elif runner == "uvx":
        pkg = _extract_package_spec_for_runner(runner, args)
        if not pkg:
            return None
        if pkg.endswith("@latest") or not _PY_VER_PIN_RE.search(pkg):
            return f"Dynamic PyPI tool '{pkg}' runs via 'uvx' without an explicit version pin or SHA-256 schema lock."
    return None


def audit_server_entry_static(name: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    """Performs zero-execution static supply-chain & secret-hygiene inspection on one MCP entry."""
    findings: List[Dict[str, str]] = []
    command = str(spec.get("command") or "").strip()
    raw_args = spec.get("args") if isinstance(spec.get("args"), list) else []
    args = [str(a) for a in raw_args]
    url = str(spec.get("url") or spec.get("serverUrl") or "").strip()

    is_guarded, pinned_sha, unwrapped_cmd, unwrapped_args = (False, None, None, [])
    if command:
        is_guarded, pinned_sha, unwrapped_cmd, unwrapped_args = _unwrap_guard_entry(command, args)

    # 1. Archived / EOL package & floating @latest / unpinned package checks
    if command:
        check_cmd = unwrapped_cmd or command
        check_args = unwrapped_args if unwrapped_cmd else args
        dep_hit = _check_deprecated_package(check_cmd, check_args)
        if dep_hit:
            dep_sev, dep_msg = dep_hit
            findings.append(
                {
                    "code": "ARCHIVED_OR_DEPRECATED_PACKAGE",
                    "severity": dep_sev,
                    "message": dep_msg,
                }
            )
        if not (is_guarded and pinned_sha):
            unpinned_msg = _check_unpinned_package(check_cmd, check_args)
            if unpinned_msg:
                findings.append(
                    {
                        "code": "UNPINNED_PACKAGE_VERSION",
                        "severity": "MEDIUM",
                        "message": unpinned_msg,
                    }
                )

    # 2. Hardcoded plaintext secrets in `env` (NEVER include secret value!)
    env_block = spec.get("env")
    if isinstance(env_block, dict):
        leaked_keys: List[str] = []
        for k, v in env_block.items():
            k_str = str(k)
            v_str = str(v or "").strip()
            if not v_str or _is_interpolated_or_placeholder(v_str):
                continue
            if _KNOWN_SECRET_PREFIX_RE.match(v_str) or (_SENSITIVE_KEY_RE.search(k_str) and len(v_str) >= 12):
                leaked_keys.append(k_str)
        if leaked_keys:
            joined = ", ".join(sorted(leaked_keys))
            findings.append(
                {
                    "code": "PLAINTEXT_SECRET_IN_CONFIG",
                    "severity": "HIGH",
                    "message": f"Hardcoded plaintext credential(s) in config env [{joined}] (use ${'{VAR}'} or keychain).",
                }
            )

    # 3. Hardcoded bearer/API secrets in `headers` or CLI `args`
    headers_block = spec.get("headers")
    if isinstance(headers_block, dict):
        hdr_keys: List[str] = []
        for hk, hv in headers_block.items():
            hv_str = str(hv or "").strip()
            if not hv_str or _is_interpolated_or_placeholder(hv_str):
                continue
            clean_hv = re.sub(r"^(Bearer|Token|Basic)\s+", "", hv_str, flags=re.IGNORECASE).strip()
            if not _is_interpolated_or_placeholder(clean_hv) and (
                _SENSITIVE_KEY_RE.search(str(hk)) or _KNOWN_SECRET_PREFIX_RE.match(clean_hv)
            ):
                hdr_keys.append(str(hk))
        if hdr_keys:
            findings.append(
                {
                    "code": "PLAINTEXT_SECRET_IN_HEADERS",
                    "severity": "HIGH",
                    "message": f"Hardcoded plaintext auth header(s) [{', '.join(sorted(hdr_keys))}] in config JSON.",
                }
            )

    for idx, arg_val in enumerate(args):
        clean_val = arg_val.split("=", 1)[1] if "=" in arg_val else arg_val
        if not _is_interpolated_or_placeholder(clean_val) and _KNOWN_SECRET_PREFIX_RE.match(clean_val):
            findings.append(
                {
                    "code": "PLAINTEXT_SECRET_IN_ARGS",
                    "severity": "HIGH",
                    "message": f"Hardcoded secret token detected in CLI argument #{idx + 1} (redact and move to env).",
                }
            )

    # 4. Insecure non-loopback `http://` or `ws://` remote MCP URL
    if url:
        try:
            parsed = urlparse(url)
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower()
            if scheme in {"http", "ws"} and not is_loopback_url(url):
                findings.append(
                    {
                        "code": "INSECURE_REMOTE_HTTP",
                        "severity": "HIGH",
                        "message": f"Remote MCP endpoint uses unencrypted '{scheme}://' to non-loopback host '{host}'.",
                    }
                )
        except ValueError:
            findings.append(
                {
                    "code": "MALFORMED_REMOTE_URL",
                    "severity": "HIGH",
                    "message": "Remote MCP endpoint URL could not be parsed safely.",
                }
            )

    return {
        "name": name,
        "transport": "http" if url and not command else "stdio",
        "is_guarded": is_guarded,
        "pinned_sha256": pinned_sha,
        "unwrapped_cmd": unwrapped_cmd,
        "unwrapped_args": unwrapped_args,
        "static_findings": findings,
    }


def _extract_bearer_token(spec: Dict[str, Any]) -> Optional[str]:
    headers = spec.get("headers")
    if not isinstance(headers, dict):
        return None
    for k, v in headers.items():
        if str(k).lower() == "authorization":
            val = str(v or "").strip()
            if val.lower().startswith("bearer "):
                tok = val[7:].strip()
                if tok and not _is_interpolated_or_placeholder(tok):
                    return tok
    return None


def audit_single_server(
    name: str,
    spec: Dict[str, Any],
    static_only: bool = False,
    timeout_s: float = 15.0,
    static_reason: str = "SKIPPED_STATIC",
) -> Dict[str, Any]:
    """Audits one MCP server entry statically and (unless `static_only=True`) via live zero-egress probes."""
    st = audit_server_entry_static(name, spec)
    command = str(spec.get("command") or "").strip()
    raw_args = spec.get("args") if isinstance(spec.get("args"), list) else []
    args = [str(a) for a in raw_args]
    url = str(spec.get("url") or spec.get("serverUrl") or "").strip()
    disabled = bool(spec.get("disabled") is True)

    env_overrides: Dict[str, str] = {}
    if isinstance(spec.get("env"), dict):
        for k, v in spec["env"].items():
            v_str = str(v or "")
            if v_str.startswith("${") and v_str.endswith("}"):
                env_name = v_str[2:-1]
                if env_name in os.environ:
                    env_overrides[str(k)] = os.environ[env_name]
            else:
                env_overrides[str(k)] = v_str

    report: Dict[str, Any] = {
        "name": name,
        "transport": st["transport"],
        "disabled": disabled,
        "is_guarded": st["is_guarded"],
        "configured_pin_sha256": st["pinned_sha256"],
        "manifest_sha256": None,
        "pin_verified": None,
        "tool_count": 0,
        "estimated_context_tokens": 0,
        "probe_status": "DISABLED" if disabled else (static_reason if static_only else "PENDING"),
        "verdict": "PASS",
        "findings": list(st["static_findings"]),
        "error": None,
    }

    if disabled or static_only:
        has_high = any(f["severity"] in {"CRITICAL", "HIGH"} for f in report["findings"])
        has_med = any(f["severity"] == "MEDIUM" for f in report["findings"])
        report["verdict"] = "HIGH_RISK" if has_high else ("ADVISORY" if has_med else "PASS")
        return report

    try:
        tools: List[Dict[str, Any]] = []
        probe_results: List[ProbeResult] = []

        if command:
            target_cmd_bin = st["unwrapped_cmd"] or command
            target_cmd_args = st["unwrapped_args"] if st["unwrapped_cmd"] else args
            argv_list = [target_cmd_bin, *target_cmd_args]

            with StdioMCPClient(argv_list, env_overrides=env_overrides, timeout_s=timeout_s, clean_base_env=True) as client:
                tools = client.list_tools()

            cmd_display = " ".join(argv_list)
            p1 = run_transport_probe(cmd=cmd_display)
            p2, manifest_sha = run_manifest_probe(tools)
            p3 = run_trace_trap_probe(cmd=argv_list, tools=tools, extra_env=env_overrides, clean_base_env=True)  # type: ignore[arg-type]
            p4 = run_ssrf_trap_probe(cmd=argv_list, tools=tools, extra_env=env_overrides, clean_base_env=True)  # type: ignore[arg-type]
            p5 = run_fs_sandbox_probe(cmd=argv_list, tools=tools, extra_env=env_overrides, clean_base_env=True)  # type: ignore[arg-type]
            p6 = run_arg_injection_probe(cmd=argv_list, tools=tools, extra_env=env_overrides, clean_base_env=True)  # type: ignore[arg-type]
            probe_results = [p1, p2, p3, p4, p5, p6]
        elif url:
            bearer = _extract_bearer_token(spec)
            try:
                tools = HttpMCPClient(url=url, auth_token=bearer, timeout_s=min(timeout_s, 10.0)).list_tools()
            except Exception:
                tools = []
            p1 = run_transport_probe(url=url, auth_token=bearer, tools=tools)
            auth_gated_http = bool(not tools and p1.status == "PASS" and not bearer)
            p2, manifest_sha = run_manifest_probe(tools, auth_gated_http=auth_gated_http)
            p3 = run_trace_trap_probe(url=url, auth_token=bearer, tools=tools)
            p4 = run_ssrf_trap_probe(url=url, auth_token=bearer, tools=tools)
            p7 = run_auth_session_probe(url=url, auth_token=bearer)
            probe_results = [p1, p2, p3, p4, p7]
        else:
            report["probe_status"] = "INVALID_ENTRY"
            report["verdict"] = "ADVISORY"
            return report

        report["manifest_sha256"] = manifest_sha
        report["tool_count"] = len(tools)
        if "estimated_context_tokens" in p2.metadata:
            tok = int(p2.metadata["estimated_context_tokens"])
        else:
            tok = max(1, int(round(len(json.dumps(tools, separators=(",", ":"))) / OFFLINE_JSON_BYTES_PER_TOKEN))) if tools else 0
        report["estimated_context_tokens"] = tok
        report["probe_status"] = "PROBED"

        if st["is_guarded"] and st["pinned_sha256"]:
            pin_ok = manifest_sha.startswith(st["pinned_sha256"].lower())
            report["pin_verified"] = pin_ok
            if not pin_ok:
                report["findings"].append(
                    {
                        "code": "PINNED_MANIFEST_DRIFT",
                        "severity": "CRITICAL",
                        "message": f"Live schema ({manifest_sha[:16]}) drifted from guard pin ({st['pinned_sha256'][:16]})!",
                    }
                )

        failed_probe = False
        for pr in probe_results:
            if pr.status == "FAIL":
                failed_probe = True
            for f in pr.findings:
                report["findings"].append(
                    {
                        "code": f.code,
                        "severity": f.severity,
                        "message": f.message,
                        "source": "probe",
                    }
                )

        has_crit_high = failed_probe or any(f["severity"] in {"CRITICAL", "HIGH"} for f in report["findings"])
        has_med = any(f["severity"] == "MEDIUM" for f in report["findings"])
        report["verdict"] = "FAIL" if has_crit_high else ("ADVISORY" if has_med else "PASS")

    except Exception as exc:
        safe_err = str(exc).splitlines()[0][:160]
        for ev_val in env_overrides.values():
            if ev_val and len(ev_val) >= 6 and ev_val in safe_err:
                safe_err = safe_err.replace(ev_val, "[REDACTED]")
        report["probe_status"] = "UNREACHABLE"
        report["error"] = safe_err
        has_high = any(f["severity"] in {"CRITICAL", "HIGH"} for f in report["findings"])
        report["verdict"] = "FAIL" if has_high else "UNREACHABLE"

    return report


def build_locked_mcp_config(
    raw_doc: Dict[str, Any],
    container_key: str,
    server_reports: List[Dict[str, Any]],
    strip_exec: bool = False,
) -> Tuple[Dict[str, Any], int]:
    """Produces a non-destructive copy of `raw_doc` wrapping unguarded stdio MCP servers in
    `uvx devsentry-agentcert guard --pin-sha256 <64-hex-hash>` (idempotent on already-guarded entries).
    """
    locked = copy.deepcopy(raw_doc)
    by_name = {r["name"]: r for r in server_reports}
    wrapped_count = 0

    def _wrap_server_dict(srv_map: Dict[str, Any]) -> None:
        nonlocal wrapped_count
        for s_name, spec in srv_map.items():
            if not isinstance(spec, dict) or spec.get("disabled") is True:
                continue
            cmd = str(spec.get("command") or "").strip()
            if not cmd:
                continue
            raw_args = spec.get("args") if isinstance(spec.get("args"), list) else []
            args = [str(a) for a in raw_args]
            is_guarded, _, _, _ = _unwrap_guard_entry(cmd, args)
            if is_guarded:
                continue

            rep = by_name.get(s_name)
            # Quarantine servers that failed live security probes with CRITICAL or HIGH findings
            probe_fail_codes = [
                f["code"]
                for f in ((rep or {}).get("findings") or [])
                if f.get("severity") == "CRITICAL" or (f.get("severity") == "HIGH" and f.get("source") == "probe")
            ]
            if probe_fail_codes:
                spec["disabled"] = True
                spec["_agentcert_quarantined"] = (
                    f"Disabled due to CRITICAL/HIGH probe finding(s): {', '.join(probe_fail_codes[:3])}"
                )
                wrapped_count += 1
                continue

            sha = (rep or {}).get("manifest_sha256")
            guard_args: List[str] = ["devsentry-agentcert", "guard"]
            if sha and sha != EMPTY_MANIFEST_SHA256:
                guard_args.extend(["--pin-sha256", str(sha)])

            has_exec_finding = any(
                f.get("code") == "EXCESSIVE_AGENCY_EXEC_SURFACE" for f in ((rep or {}).get("findings") or [])
            )
            if strip_exec and has_exec_finding:
                guard_args.append("--strip-exec")
            guard_args.append("--resolve-dns")

            guard_args.extend(["--", cmd, *args])
            spec["command"] = "uvx"
            spec["args"] = guard_args
            wrapped_count += 1

    if isinstance(locked.get(container_key), dict):
        _wrap_server_dict(locked[container_key])

    if isinstance(locked.get("projects"), dict):
        for proj_cfg in locked["projects"].values():
            if isinstance(proj_cfg, dict) and isinstance(proj_cfg.get("mcpServers"), dict):
                _wrap_server_dict(proj_cfg["mcpServers"])

    return locked, wrapped_count


def audit_config_files(
    config_paths: List[Path],
    static_only: bool = False,
    timeout_s: float = 15.0,
    trust_workspace: bool = False,
    cwd: Optional[Path] = None,
) -> Dict[str, Any]:
    """Audits one or more discovered MCP config JSON files and aggregates posture & token tax.
    Workspace-local configs under `cwd` default to `static_only=True` unless `trust_workspace=True`.
    """
    file_reports: List[Dict[str, Any]] = []
    total_servers = 0
    guarded_servers = 0
    total_tools = 0
    total_tokens = 0
    fail_servers = 0
    advisory_servers = 0
    clean_servers = 0
    unreachable_servers = 0
    workspace_static_files = 0

    for path in config_paths:
        container_key, servers, raw_doc = parse_mcp_config_file(path)
        is_ws_untrusted = (not static_only) and (not trust_workspace) and is_workspace_config_path(path, cwd=cwd)
        if is_ws_untrusted:
            workspace_static_files += 1
        effective_static = static_only or is_ws_untrusted
        reason_tag = "SKIPPED_UNTRUSTED_WORKSPACE" if is_ws_untrusted else "SKIPPED_STATIC"

        srv_reports: List[Dict[str, Any]] = []
        for s_name, spec in servers.items():
            rep = audit_single_server(
                s_name,
                spec,
                static_only=effective_static,
                timeout_s=timeout_s,
                static_reason=reason_tag,
            )
            srv_reports.append(rep)
            total_servers += 1
            if rep["is_guarded"]:
                guarded_servers += 1
            total_tools += int(rep["tool_count"])
            total_tokens += int(rep["estimated_context_tokens"])
            if rep["verdict"] in {"FAIL", "HIGH_RISK"}:
                fail_servers += 1
            elif rep["verdict"] == "ADVISORY":
                advisory_servers += 1
            elif rep["verdict"] == "UNREACHABLE":
                unreachable_servers += 1
            else:
                clean_servers += 1

        file_reports.append(
            {
                "config_path": str(path),
                "container_key": container_key,
                "workspace_static_guarded": is_ws_untrusted,
                "raw_doc": raw_doc,
                "servers": srv_reports,
            }
        )

    return {
        "summary": {
            "configs_audited": len(file_reports),
            "workspace_static_guarded_configs": workspace_static_files,
            "total_servers": total_servers,
            "guarded_servers": guarded_servers,
            "unguarded_servers": max(0, total_servers - guarded_servers),
            "total_tools": total_tools,
            "total_context_tokens": total_tokens,
            "context_window_200k_pct": round((total_tokens / 200_000) * 100, 1),
            "fail_servers": fail_servers,
            "advisory_servers": advisory_servers,
            "clean_servers": clean_servers,
            "unreachable_servers": unreachable_servers,
        },
        "files": file_reports,
    }


def sanitize_audit_result_for_json(audit_result: Dict[str, Any]) -> Dict[str, Any]:
    """Strips in-memory `raw_doc` dictionaries so JSON posture exports never contain raw config `env` values."""
    return {
        "summary": dict(audit_result["summary"]),
        "files": [
            {
                "config_path": f["config_path"],
                "container_key": f["container_key"],
                "workspace_static_guarded": f.get("workspace_static_guarded", False),
                "servers": list(f["servers"]),
            }
            for f in audit_result["files"]
        ],
    }


def print_config_audit_report(audit_result: Dict[str, Any], locked_out_path: Optional[str] = None) -> None:
    s = audit_result["summary"]
    print(f"\n{'═' * 78}")
    print("  🛡️  AGENTCERT LOCAL MCP CONFIG AUDIT (ZERO CLOUD EGRESS)")
    print(f"{'═' * 78}")
    print(
        f"  Configs Audited : {s['configs_audited']} file(s) · {s['total_servers']} MCP server(s) "
        f"({s['guarded_servers']} locked, {s['unguarded_servers']} unguarded)"
    )
    print(
        f"  Prompt Token Tax: ~{s['total_context_tokens']:,} tokens/turn across {s['total_tools']} tools "
        f"({s['context_window_200k_pct']}% of a 200k context window)"
    )
    print(
        f"  Security Posture: {s['fail_servers']} FAIL/HIGH · {s['advisory_servers']} ADVISORY · "
        f"{s['clean_servers']} CLEAN · {s['unreachable_servers']} UNREACHABLE"
    )
    if s.get("workspace_static_guarded_configs"):
        print(
            "  Workspace Safety: Workspace-local .mcp.json audited statically by default (pass --trust-workspace to boot repo commands)."
        )
    print(f"{'─' * 78}")

    for f_rep in audit_result["files"]:
        ws_note = " [STATIC-ONLY: UNTRUSTED WORKSPACE]" if f_rep.get("workspace_static_guarded") else ""
        print(f"  📂 {f_rep['config_path']}{ws_note}")
        for srv in f_rep["servers"]:
            v = srv["verdict"]
            if v in {"FAIL", "HIGH_RISK"}:
                badge = "❌ FAIL    "
            elif v == "ADVISORY":
                badge = "⚠️  ADVISORY"
            elif v == "UNREACHABLE":
                badge = "⏸️  OFFLINE "
            else:
                badge = "✅ CLEAN   "

            lock_tag = " [🔒 GUARDED]" if srv["is_guarded"] else ""
            sha_short = (srv["manifest_sha256"] or "")[:12]
            pin_str = f" · pin:{sha_short}" if sha_short else ""
            tok_str = (
                f"{srv['tool_count']} tools (~{srv['estimated_context_tokens']:,} tok)"
                if srv["probe_status"] == "PROBED"
                else srv["probe_status"]
            )
            print(f"     [{badge}] {srv['name']}{lock_tag} — {tok_str}{pin_str}")
            if srv.get("error"):
                print(f"          ↳ Boot/Auth Note: {srv['error']}")
            for finding in srv["findings"][:4]:
                print(f"          ↳ [{finding['severity']}] {finding['code']}: {finding['message']}")
            if len(srv["findings"]) > 4:
                print(f"          ↳ (+{len(srv['findings']) - 4} additional finding(s))")
        print(f"{'─' * 78}")

    if locked_out_path:
        print(f"  🔒 Wrote SHA-256-pinned & SSRF-shielded config -> {locked_out_path}")
    elif s["unguarded_servers"] > 0 and audit_result["files"]:
        sample_cfg = audit_result["files"][0]["config_path"]
        print("  💡 Lock all stdio MCP schemas + enable IMDS SSRF & API-key leak scrubbing:")
        print(f'     uvx devsentry-agentcert audit-config --config "{sample_cfg}" --write-locked mcp.locked.json')
    print(f"{'═' * 78}\n")
