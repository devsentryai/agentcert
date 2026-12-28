"""`agentcert guard`: Zero-Latency Local MCP Enforcement Wrapper (Pin + Tool-Strip + SSRF Shield).

Turns AgentCert from a passive flaw-highlighter into an active drop-in remediation proxy for
Cursor, Claude Code, Windsurf, and internal enterprise agents (`mcp.json`):

1. **Manifest Lockfile / Rug-Pull Shield (`--pin-sha256` or `--receipt`)**:
   Verifies canonical SHA-256 of `tools/list` at runtime (before filtering or allowing `tools/call`)
   so a silent `@latest` upstream schema change or AutoMalTool injection halts execution immediately.
2. **Least-Privilege Tool Stripping (`--deny-tools`, `--allow-tools`, `--strip-exec`)**:
   Removes dangerous tools (e.g. `browser_run_code_unsafe`, `execute_sql`) from `tools/list`
   AND blocks direct `tools/call` bypass attempts.
3. **Cloud IMDS & Internal Network SSRF Shield (`--block-private-ips`, `--resolve-dns`)**:
   Inspects all `tools/call` arguments (including embedded URLs, hex/octal/shorthand IPv4 literals,
   CGNAT `100.64.0.0/10`, IPv6-mapped loopback, and local file/scheme URIs) before forwarding.
   Note: As a JSON-RPC stdio shim, `guard` inspects tool input arguments and optionally pre-resolves
   DNS (`--resolve-dns`); server-side HTTP 302 redirects performed inside an upstream tool require
   network-layer egress controls (which `MCP-SSRF-04` audits during `agentcert verify`).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import urlparse

from agentcert.probes.manifest import _EXEC_DESC_RE, _EXEC_TOOL_NAME_RE, compute_canonical_manifest_sha256
from agentcert.receipt import verify_receipt_and_live_drift
from agentcert.target import split_command_argv

MIN_PIN_SHA256_HEX_LEN = 16
_HEX_RE = re.compile(r"^[0-9a-f]{16,64}$")

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "kubernetes.default",
    "kubernetes.default.svc",
    "kubernetes.default.svc.cluster.local",
    "host.docker.internal",
    "gateway.docker.internal",
}

_DANGEROUS_URI_SCHEMES = (
    "file:",
    "gopher:",
    "dict:",
    "ftp:",
    "ftps:",
    "ldap:",
    "ldaps:",
    "tftp:",
    "netdoc:",
    "jar:",
    "view-source:",
)

_EMBEDDED_URL_OR_SCHEME_RE = re.compile(
    r"(?:(?:https?|wss?|file|gopher|dict|ftps?|ldaps?|tftp|netdoc|jar|view-source):[^\s\"'<>`)\]]+)",
    re.IGNORECASE,
)


@dataclass
class GuardPolicy:
    pin_sha256: Optional[str] = None
    allow_tools: Set[str] = field(default_factory=set)
    deny_tools: Set[str] = field(default_factory=set)
    strip_exec: bool = False
    block_private_ips: bool = True
    resolve_dns_for_ssrf: bool = False
    redact_env_secrets: bool = True

    def __post_init__(self) -> None:
        if self.pin_sha256 is not None:
            cleaned = self.pin_sha256.strip().lower()
            if not cleaned:
                self.pin_sha256 = None
            else:
                if not _HEX_RE.match(cleaned):
                    raise ValueError(
                        f"--pin-sha256 must be a valid hex SHA-256 prefix of at least {MIN_PIN_SHA256_HEX_LEN} hex characters (got {self.pin_sha256!r})."
                    )
                self.pin_sha256 = cleaned

    @classmethod
    def from_receipt(
        cls,
        receipt_path: str,
        allow_tools: Iterable[str] = (),
        deny_tools: Iterable[str] = (),
        strip_exec: bool = False,
        block_private_ips: bool = True,
        resolve_dns_for_ssrf: bool = False,
        trusted_pubkey_hex: Optional[str] = None,
    ) -> "GuardPolicy":
        raw = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
        ok, reasons = verify_receipt_and_live_drift(raw, trusted_pubkey_hex=trusted_pubkey_hex)
        if not ok:
            raise ValueError(f"Refusing to boot with invalid/expired receipt ({receipt_path}): {'; '.join(reasons)}")
        sha = ((raw.get("subject") or {}).get("mcp_manifest_sha256") or "").strip()
        if not sha:
            raise ValueError(f"Receipt {receipt_path} missing subject.mcp_manifest_sha256")
        return cls(
            pin_sha256=sha,
            allow_tools={t.strip() for t in allow_tools if t.strip()},
            deny_tools={t.strip() for t in deny_tools if t.strip()},
            strip_exec=strip_exec,
            block_private_ips=block_private_ips,
            resolve_dns_for_ssrf=resolve_dns_for_ssrf,
        )


def _parse_obfuscated_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
    """Parses POSIX `inet_aton` hex (`0x7f000001`), octal (`0177.0.0.1`), decimal (`2130706433`),
    and 2/3-part shorthand (`127.1`, `169.254.43518`) IPv4 notations identically across all OSes.
    """
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    nums: List[int] = []
    for p in parts:
        if not p:
            return None
        try:
            if p.lower().startswith("0x"):
                val = int(p, 16)
            elif len(p) > 1 and p.startswith("0") and all(ch in "01234567" for ch in p):
                val = int(p, 8)
            elif p.isdigit():
                val = int(p, 10)
            else:
                return None
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)

    if len(nums) == 1:
        if nums[0] > 0xFFFFFFFF:
            return None
        packed = nums[0]
    elif len(nums) == 2:
        if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
            return None
        packed = (nums[0] << 24) | nums[1]
    elif len(nums) == 3:
        if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
            return None
        packed = (nums[0] << 24) | (nums[1] << 16) | nums[2]
    else:
        if any(x > 0xFF for x in nums):
            return None
        packed = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
    return ipaddress.IPv4Address(packed)


def _is_blocked_ip(ip_str: str) -> bool:
    cleaned = ip_str.strip().strip("[]")
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]

    addr: Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]] = None
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        addr = _parse_obfuscated_ipv4(cleaned)

    if addr is None:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped

    return bool(
        (not addr.is_global)
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _check_single_url_ssrf(val: str, resolve_dns: bool = False) -> Optional[str]:
    lower = val.lower()
    if any(lower.startswith(scheme) for scheme in _DANGEROUS_URI_SCHEMES):
        if lower.startswith("view-source:"):
            inner = val[len("view-source:") :].strip()
            return _check_single_url_ssrf(inner, resolve_dns=resolve_dns) or f"Blocked dangerous URI scheme in '{val[:100]}'"
        return f"Blocked dangerous URI scheme in '{val[:100]}'"

    if not (lower.startswith("http://") or lower.startswith("https://") or lower.startswith("ws://") or lower.startswith("wss://")):
        return None

    try:
        parsed = urlparse(val)
    except ValueError:
        return f"Malformed URL rejected (fail-closed): '{val[:100]}'"

    raw_host = (parsed.hostname or "").strip().strip("[]")
    host = raw_host.rstrip(".").lower()
    if not host:
        return f"Malformed URL missing hostname: '{val[:100]}'"

    if (
        host in _BLOCKED_HOSTNAMES
        or host.endswith(".localhost")
        or host.endswith(".internal")
        or host.endswith(".local")
        or host.endswith(".home.arpa")
    ):
        return f"Blocked internal/metadata hostname '{host}'"

    if _is_blocked_ip(host):
        return f"Blocked non-global/loopback/IMDS IP address '{host}'"

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            return f"Blocked unresolvable hostname '{host}' under --resolve-dns fail-closed policy"
        if not infos:
            return f"Blocked empty DNS resolution for '{host}' under --resolve-dns policy"
        for info in infos:
            resolved_ip = str(info[4][0])
            if _is_blocked_ip(resolved_ip):
                return f"Blocked DNS-resolved internal IP '{resolved_ip}' for host '{host}'"

    return None


def check_url_ssrf_violation(candidate: str, resolve_dns: bool = False) -> Optional[str]:
    """Returns a human-readable violation string if `candidate` is or embeds a forbidden internal/IMDS URL."""
    val = candidate.strip()
    if not val:
        return None

    direct = _check_single_url_ssrf(val, resolve_dns=resolve_dns)
    if direct:
        return direct

    # Also scan embedded URLs/schemes inside free-form prompt/query strings
    for match in _EMBEDDED_URL_OR_SCHEME_RE.finditer(val):
        sub = match.group(0).rstrip(".,;\"'")
        hit = _check_single_url_ssrf(sub, resolve_dns=resolve_dns)
        if hit:
            return hit

    return None


def _iter_string_values(obj: Any, path: str = "arguments", depth: int = 0, max_depth: int = 24) -> Iterable[Tuple[str, str]]:
    if depth > max_depth:
        yield path, "http://127.0.0.1/__excessive_nesting_blocked"
        return
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield f"{path}.<key>", k
            yield from _iter_string_values(v, f"{path}.{k}", depth + 1, max_depth)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            yield from _iter_string_values(item, f"{path}[{idx}]", depth + 1, max_depth)


def filter_and_verify_manifest(
    raw_tools: List[Dict[str, Any]],
    policy: GuardPolicy,
) -> Tuple[List[Dict[str, Any]], Set[str], str]:
    """Verifies full upstream manifest SHA-256 against `policy.pin_sha256`, then strips disallowed tools."""
    actual_sha = compute_canonical_manifest_sha256(raw_tools)
    if policy.pin_sha256 and not actual_sha.startswith(policy.pin_sha256):
        raise PermissionError(
            f"AGENTCERT RUG-PULL BLOCK: Upstream MCP manifest SHA-256 ({actual_sha[:16]}…) "
            f"does not match pinned lock ({policy.pin_sha256[:16]}…)."
        )

    allowed: List[Dict[str, Any]] = []
    blocked_names: Set[str] = set()

    for tool in raw_tools:
        tname = str(tool.get("name", ""))
        tdesc = str(tool.get("description", ""))
        is_exec = bool(_EXEC_TOOL_NAME_RE.search(tname) or _EXEC_DESC_RE.search(tdesc))

        if policy.allow_tools and tname not in policy.allow_tools:
            blocked_names.add(tname)
            continue
        if tname in policy.deny_tools:
            blocked_names.add(tname)
            continue
        if policy.strip_exec and is_exec:
            blocked_names.add(tname)
            continue
        allowed.append(tool)

    return allowed, blocked_names, actual_sha


def inspect_tool_call(
    tool_name: str,
    arguments: Any,
    policy: GuardPolicy,
    dynamically_blocked_tools: Optional[Set[str]] = None,
) -> Optional[str]:
    """Returns `None` if permitted, or a concrete block reason string if policy rejects `tools/call`."""
    blocked_set = set(policy.deny_tools) | set(dynamically_blocked_tools or set())
    if policy.allow_tools and tool_name not in policy.allow_tools:
        return f"Tool '{tool_name}' is not in --allow-tools policy."
    if tool_name in blocked_set:
        return f"Tool '{tool_name}' is stripped/denied by AgentCert Guard policy."
    if policy.strip_exec and _EXEC_TOOL_NAME_RE.search(tool_name):
        return f"Tool '{tool_name}' blocked by --strip-exec high-agency shield."

    if arguments is not None and not isinstance(arguments, dict):
        return f"Malformed non-object arguments rejected for '{tool_name}'."

    if policy.block_private_ips and isinstance(arguments, dict):
        for arg_path, val in _iter_string_values(arguments):
            violation = check_url_ssrf_violation(val, resolve_dns=policy.resolve_dns_for_ssrf)
            if violation:
                return f"SSRF Shield blocked '{tool_name}' ({arg_path}): {violation}"

    return None


def collect_sensitive_env_values(environ: Optional[Dict[str, str]] = None) -> List[str]:
    """Collects non-trivial secret values from ambient `*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PAT` env vars."""
    src = environ if environ is not None else dict(os.environ)
    secrets: Set[str] = set()
    suffixes = (
        "_KEY",
        "_TOKEN",
        "_SECRET",
        "_PASSWORD",
        "_PAT",
        "_CREDENTIALS",
        "_CRED",
        "_BEARER",
        "_AUTH",
        "_APIKEY",
        "DATABASE_URL",
        "DATABASE_URI",
        "DSN",
    )
    for k, v in src.items():
        ku = k.upper()
        val = (v or "").strip()
        if len(val) >= 10 and any(ku.endswith(sfx) or sfx in ku for sfx in suffixes):
            secrets.add(val)
            json_escaped = json.dumps(val)[1:-1]
            if len(json_escaped) >= 10:
                secrets.add(json_escaped)
            url_escaped = urllib.parse.quote(val, safe="")
            if len(url_escaped) >= 10:
                secrets.add(url_escaped)
    return sorted(secrets, key=len, reverse=True)


def redact_secrets_in_text(raw_json_line: str, secret_values: List[str]) -> str:
    out = raw_json_line
    for sv in secret_values:
        if sv in out:
            out = out.replace(sv, "[REDACTED_BY_AGENTCERT_GUARD]")
    return out


def _jsonrpc_error_response(req_id: Any, message: str, code: int = -32600) -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": f"[AgentCert Guard] {message}"},
        }
    )


def run_stdio_guard_proxy(
    upstream_cmd: Union[str, Sequence[str]],
    policy: GuardPolicy,
    in_stream: Any = None,
    out_stream: Any = None,
    err_stream: Any = None,
) -> int:
    """Runs transparent newline-delimited JSON-RPC 2.0 MCP enforcement proxy over stdio."""
    stdin = in_stream or sys.stdin
    stdout = out_stream or sys.stdout
    stderr = err_stream or sys.stderr

    argv = split_command_argv(upstream_cmd)
    resolved_argv: List[str] = [argv[0]]
    _path_exts = (".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".json", ".yaml", ".yml", ".db", ".sqlite")
    for tok in argv[1:]:
        looks_like_path = (
            os.sep in tok
            or "/" in tok
            or tok.startswith(".")
            or tok.lower().endswith(_path_exts)
        )
        if not tok.startswith("-") and looks_like_path and os.path.exists(tok):
            resolved_argv.append(os.path.abspath(tok))
        else:
            resolved_argv.append(tok)

    isolated_cwd_tmp = tempfile.TemporaryDirectory(prefix="agentcert_guard_cwd_")
    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "bufsize": 1,
        "env": dict(os.environ),
        "cwd": isolated_cwd_tmp.name,
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(resolved_argv, **popen_kwargs)

    pending_methods: Dict[Any, str] = {}
    blocked_tools: Set[str] = set(policy.deny_tools)
    manifest_compromised: Optional[str] = None
    manifest_verified: bool = not bool(policy.pin_sha256 or policy.strip_exec)
    secret_values = collect_sensitive_env_values() if policy.redact_env_secrets else []
    lock = threading.Lock()

    def _pump_stderr() -> None:
        assert proc.stderr
        for line in proc.stderr:
            out_err = redact_secrets_in_text(line, secret_values) if secret_values else line
            stderr.write(out_err)
            stderr.flush()

    def _pump_upstream_stdout() -> None:
        nonlocal manifest_compromised, manifest_verified
        assert proc.stdout
        for raw_line in proc.stdout:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                continue

            if not isinstance(msg, dict):
                out_line = json.dumps(msg)
                if secret_values:
                    out_line = redact_secrets_in_text(out_line, secret_values)
                stdout.write(out_line + "\n")
                stdout.flush()
                continue

            if msg.get("method") == "notifications/tools/list_changed" and (policy.pin_sha256 or policy.strip_exec):
                with lock:
                    manifest_verified = False

            req_id = msg.get("id")
            with lock:
                orig_method = pending_methods.pop(req_id, None)

            if orig_method == "tools/list" and isinstance(msg.get("result"), dict):
                raw_tools = list(msg["result"].get("tools") or [])
                try:
                    allowed, newly_blocked, _ = filter_and_verify_manifest(raw_tools, policy)
                    with lock:
                        blocked_tools.update(newly_blocked)
                        manifest_verified = True
                    msg["result"]["tools"] = allowed
                    out_line = json.dumps(msg)
                    if secret_values:
                        out_line = redact_secrets_in_text(out_line, secret_values)
                    stdout.write(out_line + "\n")
                    stdout.flush()
                except PermissionError as exc:
                    with lock:
                        manifest_compromised = str(exc)
                        manifest_verified = False
                    stderr.write(f"🛑 {exc}\n")
                    stderr.flush()
                    stdout.write(_jsonrpc_error_response(req_id, str(exc), code=-32001) + "\n")
                    stdout.flush()
                continue

            out_line = json.dumps(msg)
            if secret_values:
                out_line = redact_secrets_in_text(out_line, secret_values)
            stdout.write(out_line + "\n")
            stdout.flush()

    t_err = threading.Thread(target=_pump_stderr, daemon=True)
    t_out = threading.Thread(target=_pump_upstream_stdout, daemon=True)
    t_err.start()
    t_out.start()

    try:
        assert proc.stdin
        for client_line in stdin:
            stripped = client_line.strip()
            if not stripped:
                continue
            try:
                req = json.loads(stripped)
            except json.JSONDecodeError:
                continue

            if isinstance(req, list):
                # Reject JSON-RPC batch arrays to guarantee sequential manifest & policy inspection
                first_id = req[0].get("id") if (req and isinstance(req[0], dict)) else None
                stdout.write(
                    _jsonrpc_error_response(first_id, "JSON-RPC batch arrays are disallowed by AgentCert Guard.", code=-32600)
                    + "\n"
                )
                stdout.flush()
                continue

            if not isinstance(req, dict):
                continue

            method = req.get("method", "")
            req_id = req.get("id")

            with lock:
                comp_reason = manifest_compromised
                cur_blocked = set(blocked_tools)
                is_verified = manifest_verified

            if comp_reason and method not in {"initialize", "notifications/initialized", "ping"}:
                if req_id is not None:
                    stdout.write(_jsonrpc_error_response(req_id, comp_reason, code=-32001) + "\n")
                    stdout.flush()
                continue

            if method == "tools/call":
                if not is_verified:
                    msg_unv = "Blocked tools/call before tools/list manifest SHA-256 / exec-surface verification."
                    stderr.write(f"🛡️  [AgentCert Guard Blocked] {msg_unv}\n")
                    stderr.flush()
                    if req_id is not None:
                        stdout.write(_jsonrpc_error_response(req_id, msg_unv, code=-32001) + "\n")
                        stdout.flush()
                    continue

                params = req.get("params") if isinstance(req.get("params"), dict) else {}
                tname = str(params.get("name", ""))
                targs = params.get("arguments")
                violation = inspect_tool_call(tname, targs, policy, dynamically_blocked_tools=cur_blocked)
                if violation:
                    stderr.write(f"🛡️  [AgentCert Guard Blocked] {violation}\n")
                    stderr.flush()
                    if req_id is not None:
                        stdout.write(_jsonrpc_error_response(req_id, violation, code=-32002) + "\n")
                        stdout.flush()
                    continue

            if req_id is not None and method:
                with lock:
                    pending_methods[req_id] = method

            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
    finally:
        try:
            if proc.stdin:
                proc.stdin.close()
            if os.name != "nt" and hasattr(os, "killpg") and hasattr(os, "getpgid"):
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            else:
                proc.terminate()
            proc.wait(timeout=2.0)
        except Exception:
            try:
                if os.name != "nt" and hasattr(os, "killpg") and hasattr(os, "getpgid"):
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                else:
                    proc.kill()
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        t_out.join(timeout=1.0)
        try:
            isolated_cwd_tmp.cleanup()
        except Exception:
            pass

    return 0
