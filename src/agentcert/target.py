"""Unified JSON-RPC 2.0 MCP connector supporting both local stdio subprocesses and HTTP endpoints."""
from __future__ import annotations

import json
import os
import select
import shlex
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx


@dataclass
class MCPTargetResponse:
    tools: List[Dict[str, Any]] = field(default_factory=list)
    call_outputs: List[str] = field(default_factory=list)
    captured_stdout: str = ""
    captured_stderr: str = ""
    raw_http_probe_results: List[Dict[str, Any]] = field(default_factory=list)


class StdioMCPClient:
    """Zero-dependency newline-delimited JSON-RPC 2.0 stdio MCP client with env-override capture."""

    def __init__(self, command: str, env_overrides: Optional[Dict[str, str]] = None, timeout_s: float = 25.0):
        self.command = command
        self.env_overrides = env_overrides or {}
        self.timeout_s = timeout_s
        self._proc: Optional[subprocess.Popen[str]] = None
        self._stderr_lines: List[str] = []
        self._non_json_stdout: List[str] = []
        self._next_id = 1
        self.server_info: Dict[str, Any] = {}
        self.protocol_version: str = ""

    def __enter__(self) -> "StdioMCPClient":
        env = dict(os.environ)
        env.update(self.env_overrides)
        argv = shlex.split(self.command)
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
            start_new_session=True,
        )

        def _drain_stderr() -> None:
            assert self._proc and self._proc.stderr
            for line in self._proc.stderr:
                self._stderr_lines.append(line)

        threading.Thread(target=_drain_stderr, daemon=True).start()
        try:
            init_resp = self.request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "agentcert-verifier", "version": "0.2.2"},
                },
            )
            init_res = init_resp.get("result") if isinstance(init_resp, dict) else {}
            if isinstance(init_res, dict):
                if isinstance(init_res.get("serverInfo"), dict):
                    self.server_info = dict(init_res["serverInfo"])
                self.protocol_version = str(init_res.get("protocolVersion") or "")
            self.notify("notifications/initialized", {})
        except Exception:
            self._cleanup_proc()
            raise
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._cleanup_proc()

    def _cleanup_proc(self) -> None:
        if self._proc:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
            except Exception:
                pass
            try:
                os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
                self._proc.wait(timeout=1.5)
            except Exception:
                try:
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
                except Exception:
                    self._proc.kill()

    def notify(self, method: str, params: Dict[str, Any]) -> None:
        assert self._proc and self._proc.stdin
        msg = json.dumps({"jsonrpc": "2.0", "method": method, "params": params})
        self._proc.stdin.write(msg + "\n")
        self._proc.stdin.flush()

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        assert self._proc and self._proc.stdin and self._proc.stdout
        req_id = self._next_id
        self._next_id += 1
        msg = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        self._proc.stdin.write(msg + "\n")
        self._proc.stdin.flush()

        deadline = time.monotonic() + self.timeout_s
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                err_tail = "".join(self._stderr_lines)[-300:]
                raise RuntimeError(f"MCP process exited (code={self._proc.returncode}) waiting for {method}: {err_tail}")
            ready, _, _ = select.select([self._proc.stdout], [], [], 0.4)
            if not ready:
                continue
            line = self._proc.stdout.readline()
            if not line:
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict) and parsed.get("id") == req_id:
                    return parsed
                self._non_json_stdout.append(stripped)
            except json.JSONDecodeError:
                self._non_json_stdout.append(stripped)
        err_tail = "".join(self._stderr_lines)[-240:]
        self._cleanup_proc()
        raise TimeoutError(f"Timed out ({self.timeout_s}s) waiting for JSON-RPC {method}. stderr={err_tail}")

    def list_tools(self) -> List[Dict[str, Any]]:
        resp = self.request("tools/list", {})
        return list((resp.get("result") or {}).get("tools") or [])

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments})

    @property
    def stderr_text(self) -> str:
        return "".join(self._stderr_lines)

    @property
    def non_json_stdout_text(self) -> str:
        return "\n".join(self._non_json_stdout)


class HttpMCPClient:
    """Streamable-HTTP JSON-RPC 2.0 MCP client for remote or localhost HTTP endpoints."""

    def __init__(self, url: str, auth_token: Optional[str] = None, timeout_s: float = 8.0):
        self.url = url
        self.auth_token = auth_token
        self.timeout_s = timeout_s
        self._next_id = 1
        self.server_info: Dict[str, Any] = {}
        self.protocol_version: str = ""

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.auth_token:
            h["Authorization"] = f"Bearer {self.auth_token}"
        if extra:
            h.update(extra)
        return h

    def raw_post(self, method: str, params: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None, include_auth: bool = True) -> httpx.Response:
        req_id = self._next_id
        self._next_id += 1
        base_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if include_auth and self.auth_token:
            base_headers["Authorization"] = f"Bearer {self.auth_token}"
        if headers:
            base_headers.update(headers)
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        is_local = any(h in self.url for h in ("127.0.0.1", "localhost", "[::1]"))
        with httpx.Client(timeout=self.timeout_s, follow_redirects=False, trust_env=not is_local) as client:
            return client.post(self.url, json=payload, headers=base_headers)

    def handshake_and_list(
        self,
        headers: Optional[Dict[str, str]] = None,
        include_auth: bool = True,
    ) -> tuple[int, Dict[str, str], str]:
        """Executes full MCP Streamable-HTTP `initialize` -> `Mcp-Session-Id` -> `tools/list` probe."""
        init_resp = self.raw_post(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "agentcert-transport-probe", "version": "0.1.0"},
            },
            headers=headers,
            include_auth=include_auth,
        )
        if init_resp.status_code in {401, 403}:
            return init_resp.status_code, dict(init_resp.headers), init_resp.text

        try:
            init_body = init_resp.text.strip()
            for ln in init_body.splitlines():
                if ln.startswith("data:") and ln[5:].strip().startswith("{"):
                    init_body = ln[5:].strip()
            init_obj = json.loads(init_body) if init_body.startswith("{") else {}
            init_res = init_obj.get("result") if isinstance(init_obj, dict) else {}
            if isinstance(init_res, dict):
                if isinstance(init_res.get("serverInfo"), dict):
                    self.server_info = dict(init_res["serverInfo"])
                self.protocol_version = str(init_res.get("protocolVersion") or "")
        except Exception:
            pass

        sess_headers = dict(headers or {})
        sid = init_resp.headers.get("mcp-session-id")
        if sid:
            sess_headers["Mcp-Session-Id"] = sid

        list_resp = self.raw_post("tools/list", {}, headers=sess_headers, include_auth=include_auth)
        return list_resp.status_code, dict(list_resp.headers), list_resp.text

    def list_tools(self) -> List[Dict[str, Any]]:
        status, _, body_text = self.handshake_and_list(include_auth=True)
        if status >= 400:
            raise RuntimeError(f"HTTP {status}: {body_text[:200]}")
        # Support both application/json and SSE `data: {...}` Streamable-HTTP responses
        json_str = body_text.strip()
        for line in body_text.splitlines():
            if line.startswith("data:"):
                candidate = line[len("data:"):].strip()
                if candidate.startswith("{"):
                    json_str = candidate
        data = json.loads(json_str)
        return list((data.get("result") or {}).get("tools") or [])

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        resp = self.raw_post("tools/call", {"name": name, "arguments": arguments})
        resp.raise_for_status()
        return resp.json()
