"""Unified JSON-RPC 2.0 MCP connector supporting both local stdio subprocesses and HTTP endpoints."""
from __future__ import annotations

import ipaddress
import json
import os
import queue
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union
from urllib.parse import urlparse

import httpx

from agentcert import __version__

_SAFE_BASE_ENV_KEYS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TMPDIR",
    "TEMP",
    "TMP",
    "NODE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "NPM_CONFIG_CACHE",
    "UV_CACHE_DIR",
    "UV_TOOL_DIR",
    "UV_PYTHON_INSTALL_DIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "VIRTUAL_ENV",
    "PYTHONPATH",
)


def is_loopback_url(url: Optional[str]) -> bool:
    """Safely determines if `url` targets a loopback host (`localhost`, `127.0.0.0/8`, `::1`).
    Never relies on substring checks (`'localhost' in url`) that match attacker domains.
    """
    if not url:
        return False
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return False
    host = (parsed.hostname or "").strip().strip("[]").rstrip(".").lower()
    if not host:
        return False
    if host in {"localhost", "localhost.localdomain"}:
        return True
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return bool(addr.is_loopback)
    except ValueError:
        return False


def split_command_argv(command: Union[str, Sequence[str]]) -> List[str]:
    """Cross-platform command tokenizer + binary resolver (`npx` -> `npx.cmd` on Windows)."""
    if isinstance(command, (list, tuple)):
        argv = [str(x) for x in command if str(x)]
    else:
        is_posix = os.name != "nt"
        raw_tokens = shlex.split(command, posix=is_posix)
        if not is_posix:
            argv = [
                (t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in {'"', "'"} else t)
                for t in raw_tokens
            ]
        else:
            argv = raw_tokens
    if not argv:
        raise ValueError("Empty MCP command.")
    resolved_bin = shutil.which(argv[0])
    if resolved_bin:
        argv[0] = resolved_bin
    return argv


def build_subprocess_env(
    env_overrides: Optional[Dict[str, str]] = None,
    clean_base_env: bool = False,
) -> Dict[str, str]:
    """Builds subprocess environment; `clean_base_env=True` strips ambient laptop secrets."""
    if clean_base_env:
        env = {k: os.environ[k] for k in _SAFE_BASE_ENV_KEYS if k in os.environ}
    else:
        env = dict(os.environ)
    if env_overrides:
        env.update(env_overrides)
    return env


def _parse_json_or_sse_payload(body_text: str) -> Dict[str, Any]:
    json_str = (body_text or "").strip()
    for line in json_str.splitlines():
        if line.startswith("data:"):
            candidate = line[len("data:") :].strip()
            if candidate.startswith("{"):
                json_str = candidate
    return json.loads(json_str) if json_str else {}


@dataclass
class MCPTargetResponse:
    tools: List[Dict[str, Any]] = field(default_factory=list)
    call_outputs: List[str] = field(default_factory=list)
    captured_stdout: str = ""
    captured_stderr: str = ""
    raw_http_probe_results: List[Dict[str, Any]] = field(default_factory=list)


class StdioMCPClient:
    """Cross-platform newline-delimited JSON-RPC 2.0 stdio MCP client with background queue reader."""

    def __init__(
        self,
        command: Union[str, Sequence[str]],
        env_overrides: Optional[Dict[str, str]] = None,
        timeout_s: float = 40.0,
        clean_base_env: bool = False,
    ):
        self.command = command
        self.env_overrides = env_overrides or {}
        self.timeout_s = timeout_s
        self.clean_base_env = clean_base_env
        self._proc: Optional[subprocess.Popen[str]] = None
        self._stdout_queue: "queue.Queue[Optional[str]]" = queue.Queue()
        self._stderr_lines: List[str] = []
        self._non_json_stdout: List[str] = []
        self._next_id = 1
        self._isolated_cwd_tmp: Optional[tempfile.TemporaryDirectory[str]] = None
        self.server_info: Dict[str, Any] = {}
        self.server_capabilities: Dict[str, Any] = {}
        self.server_instructions: str = ""
        self.protocol_version: str = ""

    def __enter__(self) -> "StdioMCPClient":
        env = build_subprocess_env(self.env_overrides, clean_base_env=self.clean_base_env)
        argv = split_command_argv(self.command)
        # Resolve relative script/file arguments against caller cwd, then execute inside a per-session
        # 0700 isolated temp directory so third-party MCP servers calling `dotenv.config()` cannot
        # harvest a workspace `.env` file or collide across multi-user runs.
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
        self._isolated_cwd_tmp = tempfile.TemporaryDirectory(prefix="agentcert_cwd_")
        popen_kwargs: Dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
            "env": env,
            "cwd": self._isolated_cwd_tmp.name,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        self._proc = subprocess.Popen(resolved_argv, **popen_kwargs)

        def _drain_stdout() -> None:
            assert self._proc and self._proc.stdout
            try:
                for line in self._proc.stdout:
                    self._stdout_queue.put(line)
            except Exception:
                pass
            finally:
                self._stdout_queue.put(None)

        def _drain_stderr() -> None:
            assert self._proc and self._proc.stderr
            try:
                for line in self._proc.stderr:
                    self._stderr_lines.append(line)
            except Exception:
                pass

        threading.Thread(target=_drain_stdout, daemon=True).start()
        threading.Thread(target=_drain_stderr, daemon=True).start()
        try:
            init_resp = self.request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "agentcert-verifier", "version": __version__},
                },
            )
            init_res = init_resp.get("result") if isinstance(init_resp, dict) else {}
            if isinstance(init_res, dict):
                if isinstance(init_res.get("serverInfo"), dict):
                    self.server_info = dict(init_res["serverInfo"])
                if isinstance(init_res.get("capabilities"), dict):
                    self.server_capabilities = dict(init_res["capabilities"])
                if isinstance(init_res.get("instructions"), str):
                    self.server_instructions = init_res["instructions"]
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
                if os.name != "nt" and hasattr(os, "killpg") and hasattr(os, "getpgid"):
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
                else:
                    self._proc.terminate()
                self._proc.wait(timeout=1.5)
            except Exception:
                try:
                    if os.name != "nt" and hasattr(os, "killpg") and hasattr(os, "getpgid"):
                        os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
                    else:
                        self._proc.kill()
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
        if self._isolated_cwd_tmp is not None:
            try:
                self._isolated_cwd_tmp.cleanup()
            except Exception:
                pass
            self._isolated_cwd_tmp = None

    def notify(self, method: str, params: Dict[str, Any]) -> None:
        assert self._proc and self._proc.stdin
        msg = json.dumps({"jsonrpc": "2.0", "method": method, "params": params})
        self._proc.stdin.write(msg + "\n")
        self._proc.stdin.flush()

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        assert self._proc and self._proc.stdin
        req_id = self._next_id
        self._next_id += 1
        msg = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        self._proc.stdin.write(msg + "\n")
        self._proc.stdin.flush()

        deadline = time.monotonic() + self.timeout_s
        eof_seen = False
        while time.monotonic() < deadline:
            remaining = max(0.05, min(0.3, deadline - time.monotonic()))
            try:
                line = self._stdout_queue.get(timeout=remaining)
            except queue.Empty:
                if self._proc.poll() is not None and self._stdout_queue.empty():
                    err_tail = "".join(self._stderr_lines)[-300:]
                    raise RuntimeError(
                        f"MCP process exited (code={self._proc.returncode}) waiting for {method}: {err_tail}"
                    )
                continue

            if line is None:
                eof_seen = True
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
        rc = self._proc.poll()
        self._cleanup_proc()
        if eof_seen or rc is not None:
            raise RuntimeError(f"MCP process exited (code={rc}) waiting for {method}: {err_tail}")
        raise TimeoutError(f"Timed out ({self.timeout_s}s) waiting for JSON-RPC {method}. stderr={err_tail}")

    def list_tools(self) -> List[Dict[str, Any]]:
        resp = self.request("tools/list", {})
        return list((resp.get("result") or {}).get("tools") or [])

    def list_prompts(self) -> List[Dict[str, Any]]:
        if "prompts" not in self.server_capabilities:
            return []
        try:
            resp = self.request("prompts/list", {})
            return list((resp.get("result") or {}).get("prompts") or [])
        except Exception:
            return []

    def list_resources(self) -> List[Dict[str, Any]]:
        if "resources" not in self.server_capabilities:
            return []
        try:
            resp = self.request("resources/list", {})
            return list((resp.get("result") or {}).get("resources") or [])
        except Exception:
            return []

    def list_resource_templates(self) -> List[Dict[str, Any]]:
        if "resources" not in self.server_capabilities:
            return []
        try:
            resp = self.request("resources/templates/list", {})
            return list((resp.get("result") or {}).get("resourceTemplates") or [])
        except Exception:
            return []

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
        self._session_id: Optional[str] = None
        self._initialized: bool = False
        self.server_info: Dict[str, Any] = {}
        self.server_capabilities: Dict[str, Any] = {}
        self.server_instructions: str = ""
        self.protocol_version: str = ""

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.auth_token:
            h["Authorization"] = f"Bearer {self.auth_token}"
        if extra:
            h.update(extra)
        return h

    def raw_post(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        include_auth: bool = True,
    ) -> httpx.Response:
        req_id = self._next_id
        self._next_id += 1
        base_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if include_auth and self.auth_token:
            base_headers["Authorization"] = f"Bearer {self.auth_token}"
        if headers:
            base_headers.update(headers)
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        is_local = is_loopback_url(self.url)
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
                "clientInfo": {"name": "agentcert-transport-probe", "version": __version__},
            },
            headers=headers,
            include_auth=include_auth,
        )
        if init_resp.status_code in {401, 403}:
            return init_resp.status_code, dict(init_resp.headers), init_resp.text

        try:
            init_obj = _parse_json_or_sse_payload(init_resp.text)
            init_res = init_obj.get("result") if isinstance(init_obj, dict) else {}
            if isinstance(init_res, dict):
                if isinstance(init_res.get("serverInfo"), dict):
                    self.server_info = dict(init_res["serverInfo"])
                if isinstance(init_res.get("capabilities"), dict):
                    self.server_capabilities = dict(init_res["capabilities"])
                if isinstance(init_res.get("instructions"), str):
                    self.server_instructions = init_res["instructions"]
                self.protocol_version = str(init_res.get("protocolVersion") or "")
        except Exception:
            pass

        sess_headers = dict(headers or {})
        sid = init_resp.headers.get("mcp-session-id")
        if sid:
            self._session_id = sid
            sess_headers["Mcp-Session-Id"] = sid
        self._initialized = True

        list_resp = self.raw_post("tools/list", {}, headers=sess_headers, include_auth=include_auth)
        return list_resp.status_code, dict(list_resp.headers), list_resp.text

    def list_tools(self) -> List[Dict[str, Any]]:
        status, _, body_text = self.handshake_and_list(include_auth=True)
        if status >= 400:
            raise RuntimeError(f"HTTP {status}: {body_text[:200]}")
        data = _parse_json_or_sse_payload(body_text)
        return list((data.get("result") or {}).get("tools") or [])

    def _session_list_call(self, method: str, result_key: str) -> List[Dict[str, Any]]:
        if not self._initialized:
            return []
        try:
            hdrs = {"Mcp-Session-Id": self._session_id} if self._session_id else None
            resp = self.raw_post(method, {}, headers=hdrs, include_auth=True)
            if resp.status_code >= 400:
                return []
            data = _parse_json_or_sse_payload(resp.text)
            return list((data.get("result") or {}).get(result_key) or [])
        except Exception:
            return []

    def list_prompts(self) -> List[Dict[str, Any]]:
        if "prompts" not in self.server_capabilities:
            return []
        return self._session_list_call("prompts/list", "prompts")

    def list_resources(self) -> List[Dict[str, Any]]:
        if "resources" not in self.server_capabilities:
            return []
        return self._session_list_call("resources/list", "resources")

    def list_resource_templates(self) -> List[Dict[str, Any]]:
        if "resources" not in self.server_capabilities:
            return []
        return self._session_list_call("resources/templates/list", "resourceTemplates")

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if not self._initialized:
            init_resp = self.raw_post(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "agentcert-verifier", "version": __version__},
                },
                include_auth=True,
            )
            init_resp.raise_for_status()
            self._session_id = init_resp.headers.get("mcp-session-id")
            self._initialized = True

        hdrs = {"Mcp-Session-Id": self._session_id} if self._session_id else None
        resp = self.raw_post("tools/call", {"name": name, "arguments": arguments}, headers=hdrs, include_auth=True)
        resp.raise_for_status()
        return _parse_json_or_sse_payload(resp.text)
