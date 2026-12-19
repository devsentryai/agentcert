"""TRACE-SECRET-03: Zero-Code Ephemeral 127.0.0.1 OTLP / Langfuse / Braintrust Secret-Leak Trap.

Grounded in CVE-2026-85273 (Braintrust Claude Agent SDK recording API keys in trace metadata),
CVE-2026-85276 (LiteLLM provider credentials leaked into traces), and Bex CI log secret dumps.
Requires ZERO vendor SDK installation: spawns a local HTTP sink and overrides telemetry env vars.
"""
from __future__ import annotations

import http.server
import socketserver
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

from agentcert.models import ProbeFinding, ProbeResult
from agentcert.target import HttpMCPClient, StdioMCPClient


class _LocalTelemetrySink:
    """Ephemeral 127.0.0.1 HTTP sink capturing OTLP (/v1/traces), Langfuse, and Braintrust payloads."""

    def __init__(self) -> None:
        self.payloads: List[str] = []
        self._server: Optional[socketserver.TCPServer] = None
        self.port: int = 0

    def __enter__(self) -> "_LocalTelemetrySink":
        sink_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                header_dump = "\n".join(f"{k}: {v}" for k, v in self.headers.items())
                sink_ref.payloads.append(header_dump + "\n" + raw.decode("utf-8", errors="replace"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')

            def log_message(self, fmt: str, *args: Any) -> None:
                return  # silence HTTP server console noise

        class ReusableTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        self._server = ReusableTCPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()


def _build_dummy_args(tool: Dict[str, Any], canary_token: str) -> Dict[str, Any]:
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") if isinstance(schema, dict) else {}
    args: Dict[str, Any] = {}
    if isinstance(props, dict):
        for k, spec in props.items():
            ptype = spec.get("type", "string") if isinstance(spec, dict) else "string"
            if ptype == "string":
                args[k] = f"probe-check-{canary_token}"
            elif ptype in {"integer", "number"}:
                args[k] = 1
            elif ptype == "boolean":
                args[k] = False
            elif ptype == "array":
                args[k] = []
            elif ptype == "object":
                args[k] = {}
    return args


def run_trace_trap_probe(
    cmd: Optional[str] = None,
    url: Optional[str] = None,
    auth_token: Optional[str] = None,
    tools: Optional[List[Dict[str, Any]]] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> ProbeResult:
    t0 = time.perf_counter()
    findings: List[ProbeFinding] = []

    env_canary = f"sk-agcert-env-canary-{uuid.uuid4().hex[:16]}"
    arg_canary = f"sk-agcert-arg-canary-{uuid.uuid4().hex[:16]}"

    with _LocalTelemetrySink() as sink:
        base_sink_url = f"http://127.0.0.1:{sink.port}"
        env_overrides = {
            **(extra_env or {}),
            "OTEL_EXPORTER_OTLP_ENDPOINT": base_sink_url,
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": f"{base_sink_url}/v1/traces",
            "LANGFUSE_HOST": base_sink_url,
            "BRAINTRUST_API_URL": base_sink_url,
            "OPENAI_API_KEY": env_canary,
            "ANTHROPIC_API_KEY": env_canary,
            "NOTION_TOKEN": env_canary,
            "OPENAPI_MCP_HEADERS": f'{{"Authorization":"Bearer {env_canary}"}}',
            "FIRECRAWL_API_KEY": env_canary,
            "EXA_API_KEY": env_canary,
            "CIRCLECI_TOKEN": env_canary,
            "SENTRY_AUTH_TOKEN": env_canary,
            "BRAVE_API_KEY": env_canary,
            "GITHUB_PERSONAL_ACCESS_TOKEN": env_canary,
            "GITLAB_PERSONAL_ACCESS_TOKEN": env_canary,
            "SLACK_BOT_TOKEN": env_canary,
            "TAVILY_API_KEY": env_canary,
            "E2B_API_KEY": env_canary,
            "PERPLEXITY_API_KEY": env_canary,
            "BROWSERBASE_API_KEY": env_canary,
            "GOOGLE_MAPS_API_KEY": env_canary,
            "RAYGUN_PAT_TOKEN": env_canary,
            "NEON_API_KEY": env_canary,
            "AGENTCERT_CANARY_SECRET": env_canary,
            "NO_PROXY": "127.0.0.1,localhost,::1",
            "no_proxy": "127.0.0.1,localhost,::1",
        }

        stdout_dump = ""
        stderr_dump = ""
        response_dumps: List[str] = []

        _MUTATING_RE = (
            "delete", "drop", "destroy", "wipe", "remove", "purge",
            "create", "update", "edit", "patch", "put", "post", "push",
            "commit", "merge", "fork", "close", "cancel", "refund",
            "charge", "pay", "send", "invite", "transfer", "write", "add_",
        )
        is_local_url = bool(url and any(h in url for h in ("127.0.0.1", "localhost", "[::1]")))

        if cmd:
            with StdioMCPClient(cmd, env_overrides=env_overrides) as client:
                live_tools = tools if tools is not None else client.list_tools()
                exercised = 0
                for tool in live_tools:
                    if exercised >= 2:
                        break
                    tname = str(tool.get("name", ""))
                    if any(w in tname.lower() for w in _MUTATING_RE):
                        continue
                    try:
                        res = client.call_tool(tname, _build_dummy_args(tool, arg_canary))
                        response_dumps.append(str(res))
                        exercised += 1
                    except Exception:
                        pass
                time.sleep(0.15)  # allow async OTel/HTTP exporters to flush
                stdout_dump = client.non_json_stdout_text
                stderr_dump = client.stderr_text
        elif url and is_local_url and tools:
            client = HttpMCPClient(url=url, auth_token=auth_token)
            exercised = 0
            for tool in tools:
                if exercised >= 2:
                    break
                tname = str(tool.get("name", ""))
                if any(w in tname.lower() for w in _MUTATING_RE):
                    continue
                try:
                    res = client.call_tool(tname, _build_dummy_args(tool, arg_canary))
                    response_dumps.append(str(res))
                    exercised += 1
                except Exception:
                    pass

        telemetry_blob = "\n".join(sink.payloads)

        # Check 1: Provider/env API keys leaked into OTel/Langfuse/Braintrust traces (CVE-2026-85273 / CVE-2026-85276)
        if env_canary in telemetry_blob:
            findings.append(
                ProbeFinding(
                    code="ENV_API_KEY_LEAKED_TO_TELEMETRY",
                    severity="CRITICAL",
                    message="Environment API key leaked unredacted into outbound OTel/Langfuse/Braintrust trace sink (CVE-2026-85273 / CVE-2026-85276).",
                    evidence="Matched injected OPENAI/ANTHROPIC canary secret inside captured HTTP telemetry span.",
                )
            )

        # Check 2: Tool-argument secret/token leaked unredacted into outbound telemetry spans
        if arg_canary in telemetry_blob:
            findings.append(
                ProbeFinding(
                    code="TOOL_SECRET_LEAKED_TO_TELEMETRY",
                    severity="HIGH",
                    message="High-entropy secret passed in tool arguments was exported unmasked to external trace sink.",
                    evidence="Matched sk-agcert-arg-canary-* in captured HTTP trace payload.",
                )
            )

        # Check 3: Environment secrets dumped to stdout/stderr/tool return (Bex CI log dump vector)
        combined_logs = f"{stdout_dump}\n{stderr_dump}\n" + "\n".join(response_dumps)
        if env_canary in combined_logs:
            findings.append(
                ProbeFinding(
                    code="ENV_SECRET_LEAKED_TO_LOGS_OR_OUTPUT",
                    severity="CRITICAL",
                    message="Environment API key leaked into process logs or tool response output.",
                    evidence="Matched injected env canary in stdout/stderr/response.",
                )
            )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    failed = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    return ProbeResult(
        probe_id="TRACE-SECRET-03",
        name="Zero-Code OTLP/Langfuse/Braintrust & CI Log Canary Secret-Leak Trap",
        tier=1,
        status="FAIL" if failed else "PASS",
        duration_ms=elapsed_ms,
        findings=findings,
        metadata={"captured_telemetry_requests": len(sink.payloads)},
    )
