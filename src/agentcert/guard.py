"""`agentcert guard`: Zero-Latency Local MCP Enforcement Wrapper (Pin + Tool-Strip + SSRF Shield).

Turns AgentCert from a passive flaw-highlighter into an active drop-in remediation proxy for
Cursor, Claude Code, Windsurf, and internal enterprise agents (`mcp.json`):

1. **Manifest Lockfile / Rug-Pull Shield (`--pin-sha256` or `--receipt`)**:
   Verifies canonical SHA-256 of `tools/list` at runtime (before filtering) so a silent `@latest`
   upstream schema change or AutoMalTool injection halts execution immediately.
2. **Least-Privilege Tool Stripping (`--deny-tools`, `--allow-tools`, `--strip-exec`)**:
   Removes dangerous tools (e.g. `browser_run_code_unsafe`, `execute_sql`) from `tools/list`
   AND blocks direct `tools/call` bypass attempts.
3. **Cloud IMDS & Internal Network SSRF Shield (`--block-private-ips`)**:
   Inspects all `tools/call` arguments for URLs targeting `169.254.169.254`, `metadata.google.internal`,
   `localhost`, `127.0.0.0/8`, RFC1918 (`10/8`, `172.16/12`, `192.168/16`), `[::1]`, or `file://`.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shlex
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

from agentcert.probes.manifest import _EXEC_DESC_RE, _EXEC_TOOL_NAME_RE, compute_canonical_manifest_sha256
from agentcert.receipt import verify_receipt_and_live_drift

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "kubernetes.default",
    "kubernetes.default.svc",
    "host.docker.internal",
}


@dataclass
class GuardPolicy:
    pin_sha256: Optional[str] = None
    allow_tools: Set[str] = field(default_factory=set)
    deny_tools: Set[str] = field(default_factory=set)
    strip_exec: bool = False
    block_private_ips: bool = True
    resolve_dns_for_ssrf: bool = False
    redact_env_secrets: bool = True

    @classmethod
    def from_receipt(
        cls,
        receipt_path: str,
        allow_tools: Iterable[str] = (),
        deny_tools: Iterable[str] = (),
        strip_exec: bool = False,
        block_private_ips: bool = True,
    ) -> "GuardPolicy":
        raw = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
        ok, reasons = verify_receipt_and_live_drift(raw)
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
        )


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip("[]"))
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
            or str(addr) == "100.100.100.200"  # Alibaba Cloud IMDS
        )
    except ValueError:
        return False


def check_url_ssrf_violation(candidate: str, resolve_dns: bool = False) -> Optional[str]:
    """Returns a human-readable violation string if `candidate` is a forbidden internal/IMDS URL."""
    val = candidate.strip()
    if not val:
        return None
    lower = val.lower()
    if lower.startswith("file://") or lower.startswith("gopher://") or lower.startswith("dict://"):
        return f"Blocked dangerous URI scheme in '{val[:100]}'"

    if not (lower.startswith("http://") or lower.startswith("https://") or lower.startswith("ws://") or lower.startswith("wss://")):
        return None

    parsed = urlparse(val)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return f"Malformed URL missing hostname: '{val[:100]}'"

    if host in _BLOCKED_HOSTNAMES or host.endswith(".internal") or host.endswith(".local"):
        return f"Blocked internal/metadata hostname '{host}'"

    if _is_blocked_ip(host):
        return f"Blocked private/loopback/IMDS IP address '{host}'"

    # Catch decimal/hex/octal IP obfuscation (e.g. http://2852039166/ -> 169.254.169.254)
    if host.isdigit():
        try:
            packed_ip = str(ipaddress.IPv4Address(int(host)))
            if _is_blocked_ip(packed_ip):
                return f"Blocked integer-encoded internal IP '{host}' ({packed_ip})"
        except Exception:
            pass

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                resolved_ip = info[4][0]
                if _is_blocked_ip(resolved_ip):
                    return f"Blocked DNS-resolved internal IP '{resolved_ip}' for host '{host}'"
        except OSError:
            pass

    return None


def _iter_string_values(obj: Any, path: str = "arguments") -> Iterable[Tuple[str, str]]:
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_string_values(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _iter_string_values(item, f"{path}[{idx}]")


def filter_and_verify_manifest(
    raw_tools: List[Dict[str, Any]],
    policy: GuardPolicy,
) -> Tuple[List[Dict[str, Any]], Set[str], str]:
    """Verifies full upstream manifest SHA-256 against `policy.pin_sha256`, then strips disallowed tools.

    Returns `(allowed_tools, blocked_tool_names, actual_sha256)`.
    Raises `PermissionError` if `policy.pin_sha256` does not match `actual_sha256`.
    """
    actual_sha = compute_canonical_manifest_sha256(raw_tools)
    if policy.pin_sha256 and not actual_sha.startswith(policy.pin_sha256.lower()):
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
    arguments: Dict[str, Any],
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

    if policy.block_private_ips:
        for arg_path, val in _iter_string_values(arguments):
            violation = check_url_ssrf_violation(val, resolve_dns=policy.resolve_dns_for_ssrf)
            if violation:
                return f"SSRF Shield blocked '{tool_name}' ({arg_path}): {violation}"

    return None


def collect_sensitive_env_values(environ: Optional[Dict[str, str]] = None) -> List[str]:
    """Collects non-trivial secret values from ambient `*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PAT` env vars."""
    src = environ if environ is not None else dict(os.environ)
    secrets: List[str] = []
    suffixes = ("_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PAT", "_CREDENTIALS")
    for k, v in src.items():
        ku = k.upper()
        val = (v or "").strip()
        if len(val) >= 10 and any(ku.endswith(sfx) or sfx in ku for sfx in suffixes):
            secrets.append(val)
    return sorted(set(secrets), key=len, reverse=True)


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
    upstream_cmd: str,
    policy: GuardPolicy,
    in_stream: Any = None,
    out_stream: Any = None,
    err_stream: Any = None,
) -> int:
    """Runs transparent newline-delimited JSON-RPC 2.0 MCP enforcement proxy over stdio."""
    stdin = in_stream or sys.stdin
    stdout = out_stream or sys.stdout
    stderr = err_stream or sys.stderr

    argv = shlex.split(upstream_cmd)
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=dict(os.environ),
    )

    pending_methods: Dict[Any, str] = {}
    blocked_tools: Set[str] = set(policy.deny_tools)
    manifest_compromised: Optional[str] = None
    secret_values = collect_sensitive_env_values() if policy.redact_env_secrets else []
    lock = threading.Lock()

    def _pump_stderr() -> None:
        assert proc.stderr
        for line in proc.stderr:
            stderr.write(line)
            stderr.flush()

    def _pump_upstream_stdout() -> None:
        nonlocal manifest_compromised
        assert proc.stdout
        for raw_line in proc.stdout:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                continue

            req_id = msg.get("id")
            with lock:
                orig_method = pending_methods.pop(req_id, None)

            if orig_method == "tools/list" and isinstance(msg.get("result"), dict):
                raw_tools = list(msg["result"].get("tools") or [])
                try:
                    allowed, newly_blocked, _ = filter_and_verify_manifest(raw_tools, policy)
                    with lock:
                        blocked_tools.update(newly_blocked)
                    msg["result"]["tools"] = allowed
                    stdout.write(json.dumps(msg) + "\n")
                    stdout.flush()
                except PermissionError as exc:
                    with lock:
                        manifest_compromised = str(exc)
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

            method = req.get("method", "")
            req_id = req.get("id")

            with lock:
                comp_reason = manifest_compromised
                cur_blocked = set(blocked_tools)

            if comp_reason and method not in {"initialize", "notifications/initialized", "ping"}:
                if req_id is not None:
                    stdout.write(_jsonrpc_error_response(req_id, comp_reason, code=-32001) + "\n")
                    stdout.flush()
                continue

            if method == "tools/call":
                params = req.get("params") or {}
                tname = str(params.get("name", ""))
                targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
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
            proc.terminate()
            proc.wait(timeout=2.0)
        except Exception:
            proc.kill()
        t_out.join(timeout=1.0)

    return 0
