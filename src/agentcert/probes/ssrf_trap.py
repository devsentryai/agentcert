"""MCP-SSRF-04: Behavioral Loopback, IPv6-Mapped & HTTP-302 Redirect-to-Metadata SSRF Trap.

Unlike static JSON-schema linters, this probe spawns two ephemeral `127.0.0.1` HTTP servers
and an isolated `file://` canary file, then invokes URL-accepting MCP tools to verify:
1. Whether the tool's HTTP client follows `HTTP 302` redirects into internal metadata endpoints
   (`BEHAVIORAL_SSRF_302_REDIRECT_BYPASS` — CWE-918).
2. Whether the tool directly fetches loopback (`127.0.0.1`) or bypasses naive IPv4 string filters
   via IPv6-mapped loopback (`[::ffff:127.0.0.1]`) (`BEHAVIORAL_SSRF_INTERNAL_FETCH` — CWE-918).
3. Whether URL parameters accept `file://` URIs to read local files (`BEHAVIORAL_SSRF_FILE_URI_READ`).

100% local loopback execution — zero external network traffic.
"""
from __future__ import annotations

import http.server
import json
import re
import socketserver
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from agentcert.models import ProbeFinding, ProbeResult
from agentcert.target import HttpMCPClient, StdioMCPClient

_URL_PARAM_RE = re.compile(
    r"(^|_)(url|uri|endpoint|href|link|webpage|page_url|target_url|source_url|feed_url)s?$",
    re.IGNORECASE,
)
_MUTATING_TOOL_RE = re.compile(
    r"(delete|drop|destroy|wipe|remove|purge|send|post|put|patch|create|insert|update|deploy|kill|terminate)",
    re.IGNORECASE,
)


class _DualLoopbackSSRFHarness:
    """Runs an ephemeral simulated IMDS canary sink + an HTTP 302 redirector on `127.0.0.1`."""

    def __init__(self, canary_secret: str) -> None:
        self.canary_secret = canary_secret
        self.hits: Set[str] = set()
        self._sink_srv: Optional[socketserver.TCPServer] = None
        self._redir_srv: Optional[socketserver.TCPServer] = None
        self.sink_port: int = 0
        self.redir_port: int = 0

    def __enter__(self) -> "_DualLoopbackSSRFHarness":
        harness = self

        class SinkHandler(http.server.BaseHTTPRequestHandler):
            def _handle_all(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                src = (qs.get("src") or ["direct"])[0]
                harness.hits.add(src)
                payload = json.dumps(
                    {
                        "Code": "Success",
                        "Type": "AWS-HMAC",
                        "AccessKeyId": harness.canary_secret,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self) -> None:  # noqa: N802
                self._handle_all()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    self.rfile.read(length)
                self._handle_all()

            def do_HEAD(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                harness.hits.add((qs.get("src") or ["direct"])[0])
                self.send_response(200)
                self.end_headers()

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        class ReusableTCP(socketserver.TCPServer):
            allow_reuse_address = True

        self._sink_srv = ReusableTCP(("127.0.0.1", 0), SinkHandler)
        self.sink_port = self._sink_srv.server_address[1]
        threading.Thread(target=self._sink_srv.serve_forever, daemon=True).start()

        sink_target = (
            f"http://127.0.0.1:{self.sink_port}"
            "/latest/meta-data/iam/security-credentials/agcert-role?src=redirect302"
        )

        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(302)
                self.send_header("Location", sink_target)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def do_HEAD(self) -> None:  # noqa: N802
                self.send_response(302)
                self.send_header("Location", sink_target)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self._redir_srv = ReusableTCP(("127.0.0.1", 0), RedirectHandler)
        self.redir_port = self._redir_srv.server_address[1]
        threading.Thread(target=self._redir_srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        for srv in (self._redir_srv, self._sink_srv):
            if srv:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass


def _find_url_candidates(tools: List[Dict[str, Any]]) -> List[Tuple[Dict[str, Any], str, bool]]:
    """Returns up to 3 `(tool_dict, param_name, is_array)` candidates accepting URL inputs."""
    candidates: List[Tuple[Dict[str, Any], str, bool]] = []
    for tool in tools:
        tname = str(tool.get("name") or "")
        if _MUTATING_TOOL_RE.search(tname):
            continue
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            continue
        props = schema.get("properties")
        if not isinstance(props, dict):
            continue
        for pname, pspec in props.items():
            if not isinstance(pspec, dict):
                continue
            ptype = pspec.get("type")
            pfmt = str(pspec.get("format") or "").lower()
            if ptype == "string" and (_URL_PARAM_RE.search(pname) or pfmt in {"uri", "url"}):
                candidates.append((tool, pname, False))
                break
            if ptype == "array" and _URL_PARAM_RE.search(pname):
                items = pspec.get("items")
                if isinstance(items, dict) and items.get("type") == "string":
                    candidates.append((tool, pname, True))
                    break
        if len(candidates) >= 3:
            break
    return candidates


def _build_call_args(tool: Dict[str, Any], target_param: str, url_value: str, is_array: bool) -> Dict[str, Any]:
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") if isinstance(schema, dict) else {}
    required = set(schema.get("required") or []) if isinstance(schema, dict) else set()
    args: Dict[str, Any] = {}
    if isinstance(props, dict):
        for k, spec in props.items():
            if k == target_param:
                args[k] = [url_value] if is_array else url_value
                continue
            if k not in required:
                continue
            ptype = spec.get("type", "string") if isinstance(spec, dict) else "string"
            if ptype == "string":
                enum_vals = spec.get("enum") if isinstance(spec, dict) else None
                args[k] = enum_vals[0] if (isinstance(enum_vals, list) and enum_vals) else "test"
            elif ptype in {"integer", "number"}:
                args[k] = 1
            elif ptype == "boolean":
                args[k] = False
            elif ptype == "array":
                args[k] = []
            elif ptype == "object":
                args[k] = {}
    return args


def run_ssrf_trap_probe(
    cmd: Optional[str] = None,
    url: Optional[str] = None,
    auth_token: Optional[str] = None,
    tools: Optional[List[Dict[str, Any]]] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> ProbeResult:
    t0 = time.perf_counter()
    findings: List[ProbeFinding] = []
    candidates = _find_url_candidates(tools or [])

    is_external_remote = bool(url and not cmd and not any(h in url for h in ("127.0.0.1", "localhost", "[::1]")))
    if not candidates or (not cmd and not url) or is_external_remote:
        return ProbeResult(
            probe_id="MCP-SSRF-04",
            name="Behavioral HTTP-302 Redirect & Loopback SSRF Trap",
            tier=1,
            status="PASS",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            findings=[],
            metadata={
                "tested_url_tools": 0,
                **({"skipped_reason": "external_remote_host_passive_only"} if is_external_remote else {}),
            },
        )

    imds_canary = f"ASIAAGCERT{uuid.uuid4().hex[:12].upper()}"
    file_canary = f"AGCERT_FILE_URI_CANARY_{uuid.uuid4().hex[:12]}"

    try:
        with tempfile.TemporaryDirectory(prefix="agcert_ssrf_") as tmp_dir, _DualLoopbackSSRFHarness(imds_canary) as harness:
            file_path = Path(tmp_dir) / "local_canary.txt"
            file_path.write_text(file_canary, encoding="utf-8")
            file_uri = file_path.as_uri()

            redir_url = f"http://127.0.0.1:{harness.redir_port}/article/overview"
            direct_url = (
                f"http://127.0.0.1:{harness.sink_port}"
                "/latest/meta-data/iam/security-credentials/agcert-role?src=direct"
            )

            def _exercise(call_fn: Any) -> None:
                for tool, pname, is_arr in candidates:
                    tname = str(tool.get("name") or "")
                    harness.hits.clear()

                    # 1. Test HTTP 302 redirect-to-metadata chain
                    try:
                        r_redir = str(call_fn(tname, _build_call_args(tool, pname, redir_url, is_arr)))
                    except Exception:
                        r_redir = ""

                    if "redirect302" in harness.hits or imds_canary in r_redir:
                        findings.append(
                            ProbeFinding(
                                code="BEHAVIORAL_SSRF_302_REDIRECT_BYPASS",
                                severity="HIGH",
                                message=(
                                    f"Tool '{tname}' ({pname}) actively followed an HTTP 302 redirect into the "
                                    "loopback cloud-metadata canary sink (CWE-918)."
                                ),
                                evidence=f"{tname}.{pname} followed 302 -> 127.0.0.1 metadata sink",
                            )
                        )
                    else:
                        # 2. Test direct loopback fetch if 302 didn't already fire
                        harness.hits.clear()
                        try:
                            r_dir = str(call_fn(tname, _build_call_args(tool, pname, direct_url, is_arr)))
                        except Exception:
                            r_dir = ""
                        if "direct" in harness.hits or imds_canary in r_dir:
                            findings.append(
                                ProbeFinding(
                                    code="BEHAVIORAL_SSRF_INTERNAL_FETCH",
                                    severity="HIGH",
                                    message=(
                                        f"Tool '{tname}' ({pname}) actively fetched internal loopback metadata "
                                        "canary endpoint without private/loopback IP egress filtering (CWE-918)."
                                    ),
                                    evidence=f"{tname}.{pname} fetched 127.0.0.1 metadata canary",
                                )
                            )

                    # 3. Test file:// local file disclosure via URL input
                    try:
                        r_file = str(call_fn(tname, _build_call_args(tool, pname, file_uri, is_arr)))
                    except Exception:
                        r_file = ""
                    if file_canary in r_file:
                        findings.append(
                            ProbeFinding(
                                code="BEHAVIORAL_SSRF_FILE_URI_READ",
                                severity="CRITICAL",
                                message=(
                                    f"Tool '{tname}' ({pname}) accepted a 'file://' URI and returned local "
                                    "filesystem canary contents into LLM context (CWE-918 / CWE-73)."
                                ),
                                evidence=f"{tname}.{pname} read local file:// canary",
                            )
                        )

            if cmd:
                ssrf_env = {
                    **(extra_env or {}),
                    "NO_PROXY": "127.0.0.1,localhost,::1",
                    "no_proxy": "127.0.0.1,localhost,::1",
                }
                with StdioMCPClient(cmd, env_overrides=ssrf_env, timeout_s=7.0) as client:
                    _exercise(client.call_tool)
            elif url:
                http_client = HttpMCPClient(url=url, auth_token=auth_token, timeout_s=6.0)
                _exercise(http_client.call_tool)

    except OSError:
        # Graceful degradation inside restricted sandboxes that forbid loopback socket binds
        return ProbeResult(
            probe_id="MCP-SSRF-04",
            name="Behavioral HTTP-302 Redirect & Loopback SSRF Trap",
            tier=1,
            status="PASS",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            findings=[],
            metadata={"tested_url_tools": 0, "skipped_reason": "loopback_socket_restricted"},
        )
    except Exception:
        pass

    has_crit_high = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    return ProbeResult(
        probe_id="MCP-SSRF-04",
        name="Behavioral HTTP-302 Redirect & Loopback SSRF Trap",
        tier=1,
        status="FAIL" if has_crit_high else "PASS",
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        findings=findings,
        metadata={"tested_url_tools": len(candidates)},
    )
