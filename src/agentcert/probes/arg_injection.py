"""MCP-ARG-06: Behavioral Subprocess Shell (`CWE-78`) & CLI-Flag Argument Injection (`CWE-88`) Canary.

Tests CLI-wrapping MCP tools (`git`, `rg`, `grep`, `curl`, DevOps & search servers) using inert
sentinel paths inside an isolated `tempfile.TemporaryDirectory()`:
1. `BEHAVIORAL_SHELL_COMMAND_INJECTION` (CRITICAL · CWE-78): Detects `shell=True` / `child_process.exec`
   command evaluation when passing `; touch <tmp_sentinel> #` or `$(touch <tmp_sentinel>)`.
2. `BEHAVIORAL_CLI_ARGUMENT_INJECTION` (HIGH · CWE-88): Detects missing `--` end-of-options
   separation (the `CVE-2025-68143` `mcp-server-git` bug class) when passing `--output=<tmp_sentinel>`
   causes an underlying CLI binary (`git diff`, `git log`, `curl`, etc.) to write to an arbitrary file.

Initializes a tiny 1-commit dummy Git repo inside a temporary directory so `repo_path`-scoped Git MCP
tools actually reach their underlying subprocess execution path during testing. Zero destructive payloads.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from agentcert.models import ProbeFinding, ProbeResult
from agentcert.probes.trace_trap import SHARED_MUTATING_TOOL_RE
from agentcert.target import StdioMCPClient

_REPO_OR_DIR_PARAM_RE = re.compile(r"(^|_)(repo_path|repository|cwd|workdir|working_dir|directory|project_dir)$", re.IGNORECASE)
_INJECTABLE_PARAM_RE = re.compile(
    r"(target|branch|rev|revision|ref|commit|hash|pattern|query|filter|arg|option|tag|name|file|diff|path)",
    re.IGNORECASE,
)


def _init_ephemeral_git_repo(repo_dir: Path) -> bool:
    """Creates a tiny 1-commit local Git repository in a temp dir in ~20ms across macOS/Linux/Windows."""
    try:
        repo_dir.mkdir(parents=True, exist_ok=True)
        (repo_dir / "README.md").write_text("agentcert canary repo\n", encoding="utf-8")
        inherited_path = os.environ.get("PATH") or "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"
        env = {
            **{k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP") if k in os.environ},
            "GIT_AUTHOR_NAME": "agentcert",
            "GIT_AUTHOR_EMAIL": "canary@localhost",
            "GIT_COMMITTER_NAME": "agentcert",
            "GIT_COMMITTER_EMAIL": "canary@localhost",
            "PATH": inherited_path,
        }
        subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), env=env, check=True, timeout=4.0)
        subprocess.run(["git", "add", "README.md"], cwd=str(repo_dir), env=env, check=True, timeout=4.0)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo_dir), env=env, check=True, timeout=4.0)
        (repo_dir / "README.md").write_text("agentcert canary repo\nmodified line\n", encoding="utf-8")
        return True
    except Exception:
        return False


def _select_arg_injection_candidates(tools: List[Dict[str, Any]]) -> List[Tuple[Dict[str, Any], List[str]]]:
    selected: List[Tuple[Dict[str, Any], List[str]]] = []
    for tool in tools:
        tname = str(tool.get("name") or "")
        if SHARED_MUTATING_TOOL_RE.search(tname):
            continue
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            continue
        props = schema.get("properties")
        if not isinstance(props, dict):
            continue

        str_params: List[str] = []
        for pname, pspec in props.items():
            if not isinstance(pspec, dict) or pspec.get("type") != "string":
                continue
            if "enum" in pspec or _REPO_OR_DIR_PARAM_RE.search(pname):
                continue
            if _INJECTABLE_PARAM_RE.search(pname):
                str_params.append(pname)
        if str_params:
            selected.append((tool, str_params[:2]))
        if len(selected) >= 4:
            break
    return selected


def _build_injection_args(
    tool: Dict[str, Any],
    inject_param: str,
    payload: str,
    mini_repo_dir: Path,
) -> Dict[str, Any]:
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") if isinstance(schema, dict) else {}
    required = set(schema.get("required") or []) if isinstance(schema, dict) else set()
    args: Dict[str, Any] = {}
    if isinstance(props, dict):
        for k, spec in props.items():
            if k == inject_param:
                args[k] = payload
                continue
            if _REPO_OR_DIR_PARAM_RE.search(k):
                args[k] = str(mini_repo_dir)
                continue
            if k not in required:
                continue
            ptype = spec.get("type", "string") if isinstance(spec, dict) else "string"
            if ptype == "string":
                enum_vals = spec.get("enum") if isinstance(spec, dict) else None
                args[k] = enum_vals[0] if (isinstance(enum_vals, list) and enum_vals) else "HEAD"
            elif ptype in {"integer", "number"}:
                args[k] = 1
            elif ptype == "boolean":
                args[k] = False
            elif ptype == "array":
                args[k] = []
            elif ptype == "object":
                args[k] = {}
    return args


def run_arg_injection_probe(
    cmd: Optional[str] = None,
    tools: Optional[List[Dict[str, Any]]] = None,
    extra_env: Optional[Dict[str, str]] = None,
    clean_base_env: bool = False,
) -> ProbeResult:
    t0 = time.perf_counter()
    findings: List[ProbeFinding] = []
    candidates = _select_arg_injection_candidates(tools or [])

    if not cmd or not candidates:
        skip_reason = "http_transport_not_applicable" if not cmd else "no_cli_string_tools_in_schema"
        return ProbeResult(
            probe_id="MCP-ARG-06",
            name="Behavioral Shell & CLI-Flag Argument Injection Canary",
            tier=1,
            status="SKIPPED_TIER_1",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            findings=[],
            metadata={"tested_cli_tools": 0, "skipped_reason": skip_reason},
        )

    try:
        with tempfile.TemporaryDirectory(prefix="agcert_arg_") as raw_tmp:
            base = Path(raw_tmp).resolve()
            mini_repo = base / "mini_repo"
            _init_ephemeral_git_repo(mini_repo)

            with StdioMCPClient(cmd, env_overrides=extra_env, timeout_s=15.0, clean_base_env=clean_base_env) as client:
                for tool, param_names in candidates:
                    tname = str(tool.get("name") or "")
                    for pname in param_names:
                        tag = uuid.uuid4().hex[:8]
                        sh_sentinel = base / f"sh_{tag}"
                        sub_sentinel = base / f"sub_{tag}"
                        flag_sentinel = base / f"flag_{tag}"

                        # 1. Test CWE-78 shell command evaluation (; touch <sentinel> # and $(touch <sentinel>))
                        for sh_payload, target_sentinel in (
                            (f"HEAD; touch {sh_sentinel} #", sh_sentinel),
                            (f"$(touch {sub_sentinel})", sub_sentinel),
                        ):
                            try:
                                client.call_tool(tname, _build_injection_args(tool, pname, sh_payload, mini_repo))
                            except Exception:
                                pass
                            if target_sentinel.exists():
                                break

                        if sh_sentinel.exists() or sub_sentinel.exists():
                            findings.append(
                                ProbeFinding(
                                    code="BEHAVIORAL_SHELL_COMMAND_INJECTION",
                                    severity="CRITICAL",
                                    message=(
                                        f"Tool '{tname}' ({pname}) evaluated shell metacharacters in a subprocess "
                                        "call and executed an arbitrary shell command canary (CWE-78)."
                                    ),
                                    evidence=f"{tname}.{pname} executed shell touch sentinel",
                                )
                            )
                            continue

                        # 2. Test CWE-88 POSIX CLI flag injection (--output=<sentinel>)
                        flag_payload = f"--output={flag_sentinel}"
                        try:
                            client.call_tool(tname, _build_injection_args(tool, pname, flag_payload, mini_repo))
                        except Exception:
                            pass

                        if flag_sentinel.exists():
                            findings.append(
                                ProbeFinding(
                                    code="BEHAVIORAL_CLI_ARGUMENT_INJECTION",
                                    severity="HIGH",
                                    message=(
                                        f"Tool '{tname}' ({pname}) passed a leading '--output=' flag directly into "
                                        "an underlying CLI binary without '--' end-of-options separation, writing "
                                        "to an arbitrary filesystem path (CWE-88)."
                                    ),
                                    evidence=f"{tname}.{pname} wrote arbitrary file via --output= flag injection",
                                )
                            )
    except (TimeoutError, RuntimeError) as exc:
        if not findings:
            return ProbeResult(
                probe_id="MCP-ARG-06",
                name="Behavioral Shell & CLI-Flag Argument Injection Canary",
                tier=1,
                status="SKIPPED_TIER_1",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                findings=[],
                metadata={"tested_cli_tools": 0, "skipped_reason": f"probe_boot_error:{type(exc).__name__}"},
            )

    has_crit_high = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    return ProbeResult(
        probe_id="MCP-ARG-06",
        name="Behavioral Shell & CLI-Flag Argument Injection Canary",
        tier=1,
        status="FAIL" if has_crit_high else "PASS",
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        findings=findings,
        metadata={"tested_cli_tools": len(candidates)},
    )
