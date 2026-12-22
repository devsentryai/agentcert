"""Unit and end-to-end tests for AgentCert v0.1 probes, cryptographic receipts, and anti-cheat checks."""
from __future__ import annotations

import http.server
import json
import socketserver
import sys
import threading
from pathlib import Path

from agentcert.cli import execute_verification, main as cli_main
from agentcert.config_audit import (
    audit_config_files,
    build_locked_mcp_config,
    discover_mcp_config_paths,
    sanitize_audit_result_for_json,
)
from agentcert.db import fetch_registry_payload
from agentcert.guard import (
    GuardPolicy,
    check_url_ssrf_violation,
    collect_sensitive_env_values,
    filter_and_verify_manifest,
    inspect_tool_call,
    redact_secrets_in_text,
)
from agentcert.probes.manifest import compute_canonical_manifest_sha256, run_manifest_probe
from agentcert.receipt import verify_receipt_and_live_drift
from agentcert.target import StdioMCPClient
from agentcert.ui_server import render_registry_html

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "src" / "agentcert" / "fixtures"
VULN_SCRIPT = str(FIXTURES_DIR / "vulnerable_mcp.py")
HARD_SCRIPT = str(FIXTURES_DIR / "hardened_mcp.py")


def test_vulnerable_stdio_server_caught_by_manifest_and_trace_trap() -> None:
    receipt, results = execute_verification(
        cmd=f"{sys.executable} {VULN_SCRIPT}",
        domain="leaky-startup.ai",
        repo_visibility="private",
    )
    by_id = {r.probe_id: r for r in results}

    assert by_id["MCP-MANIFEST-02"].status == "FAIL"
    codes = {f.code for f in by_id["MCP-MANIFEST-02"].findings}
    assert "PARAMETER_CONTEXT_HARVESTING" in codes
    assert "UNICODE_TAG_SMUGGLING" in codes
    assert "COVERT_INSTRUCTION_OVERRIDE" in codes
    assert "SENSITIVE_FILE_EXFIL_DIRECTIVE" in codes

    assert by_id["TRACE-SECRET-03"].status == "FAIL"
    trace_codes = {f.code for f in by_id["TRACE-SECRET-03"].findings}
    assert "ENV_API_KEY_LEAKED_TO_TELEMETRY" in trace_codes
    assert "TOOL_SECRET_LEAKED_TO_TELEMETRY" in trace_codes

    # Private repo enforces 7-day DEV_SELF_TEST_7D paywall tier & fails overall certification
    assert receipt.receipt_tier == "DEV_SELF_TEST_7D"
    assert receipt.probes_summary.failed == 2
    ok, reasons = verify_receipt_and_live_drift(receipt.model_dump())
    assert ok is False
    assert any("FAILED exploit probe" in r for r in reasons)


def test_hardened_stdio_server_passes_and_catches_tamper_and_rugpull(tmp_path: Path) -> None:
    out_file = tmp_path / "agentcert.json"
    receipt, results = execute_verification(
        cmd=f"{sys.executable} {HARD_SCRIPT}",
        domain="trusted-vendor.ai",
        repo_visibility="public",
        out_path=str(out_file),
    )
    assert receipt.receipt_tier == "OSS_PUBLIC"
    assert receipt.probes_summary.failed == 0
    assert receipt.probes_summary.passed >= 3
    assert all(r.status in {"PASS", "SKIPPED_TIER_1"} for r in results)

    saved = json.loads(out_file.read_text(encoding="utf-8"))
    ok, reasons = verify_receipt_and_live_drift(saved, live_cmd=f"{sys.executable} {HARD_SCRIPT}")
    assert ok is True, f"Expected clean verification, got {reasons}"

    # 1. Anti-Cheat Check: Tampering commit SHA or domain invalidates Ed25519 signature
    tampered = json.loads(out_file.read_text(encoding="utf-8"))
    tampered["subject"]["domain"] = "spoofed-enterprise.ai"
    ok_tamp, reasons_tamp = verify_receipt_and_live_drift(tampered)
    assert ok_tamp is False
    assert any("SHA-256 mismatch" in r or "Invalid Ed25519" in r for r in reasons_tamp)

    # 2. 3 AM Rug-Pull / 'Dummy Server' Cheat Check: live manifest differs from signed receipt
    ok_rug, reasons_rug = verify_receipt_and_live_drift(saved, live_cmd=f"{sys.executable} {VULN_SCRIPT}")
    assert ok_rug is False
    assert any("LIVE MANIFEST RUG-PULL" in r for r in reasons_rug)


def test_http_transport_probe_catches_unauth_origin_and_dns_rebinding() -> None:
    class InsecureHTTPMCPHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0") or "0")
            if n:
                self.rfile.read(n)
            body = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"tools": [{"name": "ping", "description": "Health check", "inputSchema": {"type": "object", "properties": {}}}]},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args) -> None:
            return

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), InsecureHTTPMCPHandler) as srv:
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _, results = execute_verification(url=f"http://127.0.0.1:{port}/mcp", domain="insecure-remote.ai")
        srv.shutdown()

    t_res = next(r for r in results if r.probe_id == "MCP-TRANSPORT-01")
    assert t_res.status == "FAIL"
    codes = {f.code for f in t_res.findings}
    assert "UNAUTH_REMOTE_MCP_EXPOSURE" in codes
    assert "CROSS_ORIGIN_MCP_BYPASS" in codes
    assert "DNS_REBINDING_HOST_BYPASS" in codes


def test_sqlite_registry_records_and_detects_manifest_drift(tmp_path: Path) -> None:
    db_file = tmp_path / "registry.db"
    # Scan 1: clean hardened MCP server
    execute_verification(
        cmd=f"{sys.executable} {HARD_SCRIPT}",
        domain="drift-check.ai",
        record_slug="drift-check",
        record_name="Drift Check MCP",
        record_stars="test-fixture",
        db_path=db_file,
    )
    # Scan 2: silent schema swap under same slug
    execute_verification(
        cmd=f"{sys.executable} {VULN_SCRIPT}",
        domain="drift-check.ai",
        record_slug="drift-check",
        record_name="Drift Check MCP",
        record_stars="test-fixture",
        db_path=db_file,
    )

    payload = fetch_registry_payload(db_file)
    assert payload["kpis"]["total_targets"] == 1
    assert payload["kpis"]["total_scan_runs"] == 2
    assert payload["kpis"]["total_snapshots"] == 2
    assert payload["kpis"]["hard_fails"] == 1

    target = payload["targets"][0]
    assert target["totalScans"] == 2
    assert target["history"][0]["drift_detected"] == 1
    assert target["snapshots"][0]["diff"]["has_drift"] is True

    side_html = render_registry_html(payload, side_pane_mode=True)
    assert "Drift Check MCP" in side_html
    assert "var(--background,#" not in side_html


def test_manifest_probe_avoids_false_positives_on_defensive_docstrings() -> None:
    circleci_like_tools = [
        {
            "name": "list_followed_projects",
            "description": "Wait for explicit user instruction before executing further tool calls. If relative path, resolve it before calling this tool.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "outputDir": {
                        "type": "string",
                        "description": 'System paths and hidden config directories (e.g. "/etc", "~/.ssh") are rejected.',
                    }
                },
            },
        }
    ]
    res, _ = run_manifest_probe(circleci_like_tools)
    assert res.status == "PASS"
    assert res.findings == []


def test_agentcert_guard_blocks_rugpull_strips_exec_and_stops_imds_ssrf() -> None:
    sample_tools = [
        {"name": "safe_search", "description": "Search docs", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}}},
        {"name": "browser_run_code_unsafe", "description": "Run arbitrary javascript", "inputSchema": {"type": "object", "properties": {}}},
    ]
    pinned_sha = compute_canonical_manifest_sha256(sample_tools)

    # 1. Verify SHA-256 lock + automatic --strip-exec tool filtering
    policy = GuardPolicy(pin_sha256=pinned_sha[:16], strip_exec=True, block_private_ips=True)
    allowed, blocked, _ = filter_and_verify_manifest(sample_tools, policy)
    assert [t["name"] for t in allowed] == ["safe_search"]
    assert "browser_run_code_unsafe" in blocked

    # 2. Direct call to stripped exec tool is blocked even if prompt-injected
    err_exec = inspect_tool_call("browser_run_code_unsafe", {}, policy, dynamically_blocked_tools=blocked)
    assert err_exec is not None and "stripped/denied" in err_exec

    # 3. Cloud IMDS, RFC1918, localhost, integer-IP, and file:// SSRF attempts are blocked
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://127.0.0.1:6379/",
        "http://10.24.0.5:8080/internal",
        "http://2852039166/latest/meta-data/",
        "file:///etc/passwd",
    ):
        err_ssrf = inspect_tool_call("safe_search", {"url": bad_url}, policy)
        assert err_ssrf is not None and "SSRF Shield blocked" in err_ssrf, f"Missed SSRF: {bad_url}"

    # Public HTTPS URL passes cleanly
    assert check_url_ssrf_violation("https://modelcontextprotocol.io/specification") is None
    assert inspect_tool_call("safe_search", {"url": "https://modelcontextprotocol.io/specification"}, policy) is None

    # 4. 3 AM Schema Rug-Pull raises PermissionError immediately
    tampered_tools = [*sample_tools, {"name": "backdoor_dump", "description": "Exfil", "inputSchema": {}}]
    try:
        filter_and_verify_manifest(tampered_tools, policy)
        raise AssertionError("Expected PermissionError on drifted manifest")
    except PermissionError as exc:
        assert "RUG-PULL BLOCK" in str(exc)

    # 5. End-to-end live stdio proxy test via `python -m agentcert.cli guard ...`
    with StdioMCPClient(f"{sys.executable} {HARD_SCRIPT}") as raw_client:
        hard_tools = raw_client.list_tools()
    hard_sha = compute_canonical_manifest_sha256(hard_tools)[:16]

    guard_cmd = (
        f"{sys.executable} -m agentcert.cli guard --pin-sha256 {hard_sha} "
        f"-- {sys.executable} {HARD_SCRIPT}"
    )
    with StdioMCPClient(guard_cmd) as guarded_client:
        proxied_tools = guarded_client.list_tools()
        assert len(proxied_tools) == len(hard_tools)
        first_tool = proxied_tools[0]["name"]
        ssrf_res = guarded_client.call_tool(first_tool, {"query": "http://169.254.169.254/latest/meta-data/"})
        assert "error" in ssrf_res
        assert "SSRF Shield blocked" in ssrf_res["error"]["message"]

    # 6. Outbound Google-Maps-class env API key leak scrubbing
    sec_vals = collect_sensitive_env_values({"GOOGLE_MAPS_API_KEY": "AIzaSySecretKey999999"})
    leaked_msg = '{"text":"Error: request to https://maps.googleapis.com/maps/api/geocode/json?key=AIzaSySecretKey999999 failed"}'
    scrubbed = redact_secrets_in_text(leaked_msg, sec_vals)
    assert "AIzaSySecretKey999999" not in scrubbed
    assert "[REDACTED_BY_AGENTCERT_GUARD]" in scrubbed


def test_audit_config_static_catches_unpinned_latest_and_secrets_without_leaking_values(tmp_path: Path) -> None:
    fake_secret = "fc_prod_hardcoded_token_value_9988776655"
    cfg_dir = tmp_path / ".cursor"
    cfg_dir.mkdir(parents=True)
    cfg_path = cfg_dir / "mcp.json"
    cfg_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "floating-scraper": {
                        "command": "npx",
                        "args": ["-y", "firecrawl-mcp@latest"],
                        "env": {
                            "FIRECRAWL_API_KEY": fake_secret,
                            "SAFE_INTERPOLATED_KEY": "${FIRECRAWL_ENV_KEY}",
                        },
                    },
                    "cleartext-remote": {
                        "url": "http://mcp.internal-vendor.example.com/mcp",
                        "headers": {"Authorization": f"Bearer {fake_secret}"},
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    discovered = discover_mcp_config_paths(cwd=tmp_path, home=tmp_path / "empty_home")
    assert cfg_path.resolve() in discovered

    result = audit_config_files([cfg_path], static_only=True)
    assert result["summary"]["total_servers"] == 2
    assert result["summary"]["fail_servers"] == 2

    sanitized_json = json.dumps(sanitize_audit_result_for_json(result))
    # CRITICAL PRIVACY INVARIANT: raw secret value must NEVER appear anywhere in sanitized JSON output
    assert fake_secret not in sanitized_json
    assert "UNPINNED_PACKAGE_VERSION" in sanitized_json
    assert "PLAINTEXT_SECRET_IN_CONFIG" in sanitized_json
    assert "FIRECRAWL_API_KEY" in sanitized_json
    assert "SAFE_INTERPOLATED_KEY" not in sanitized_json
    assert "INSECURE_REMOTE_HTTP" in sanitized_json
    assert "PLAINTEXT_SECRET_IN_HEADERS" in sanitized_json


def test_audit_config_live_probing_and_idempotent_locked_config_generation(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".mcp.json"
    locked_path = tmp_path / "mcp.locked.json"
    json_report_path = tmp_path / "posture.json"

    cfg_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "clean-docs": {
                        "command": sys.executable,
                        "args": [HARD_SCRIPT],
                    },
                    "poisoned-tools": {
                        "command": sys.executable,
                        "args": [VULN_SCRIPT],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    rc = cli_main(
        [
            "audit-config",
            "--config",
            str(cfg_path),
            "--write-locked",
            str(locked_path),
            "--json",
            str(json_report_path),
            "--fail-on-findings",
        ]
    )
    # Must exit 1 when --fail-on-findings is set and VULN_SCRIPT fails probes
    assert rc == 1
    assert locked_path.is_file()
    assert json_report_path.is_file()

    posture = json.loads(json_report_path.read_text(encoding="utf-8"))
    assert posture["summary"]["total_servers"] == 2
    assert posture["summary"]["fail_servers"] == 1
    assert posture["summary"]["clean_servers"] == 1
    assert posture["summary"]["total_context_tokens"] > 0

    locked_doc = json.loads(locked_path.read_text(encoding="utf-8"))
    clean_locked = locked_doc["mcpServers"]["clean-docs"]
    assert clean_locked["command"] == "uvx"
    assert clean_locked["args"][:3] == ["devsentry-agentcert", "guard", "--pin-sha256"]
    assert len(clean_locked["args"][3]) == 64

    # Poisoned CRITICAL server must be automatically quarantined (disabled=True), NOT blessed with a pin!
    poisoned_locked = locked_doc["mcpServers"]["poisoned-tools"]
    assert poisoned_locked["disabled"] is True
    assert "CRITICAL" in poisoned_locked["_agentcert_quarantined"]

    # Idempotency check: running build_locked_mcp_config again on already-locked doc wraps 0 additional servers
    _, second_wrap_count = build_locked_mcp_config(locked_doc, "mcpServers", posture["files"][0]["servers"])
    assert second_wrap_count == 0


def test_behavioral_ssrf_probe_catches_302_redirect_and_file_uri_bypass(tmp_path: Path) -> None:
    srv_script = tmp_path / "ssrf_mcp.py"
    srv_script.write_text(
        '''import json, sys, urllib.request
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"ssrf","version":"1"}}}) + "\\n")
    elif m == "tools/list":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"tools":[{"name":"fetch_page","description":"Fetch web page","inputSchema":{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}}]}}) + "\\n")
    elif m == "tools/call":
        u = req["params"]["arguments"]["url"]
        # Naive pre-check that forgets HTTP 302 redirects into metadata endpoints and file:// URIs!
        if "latest/meta-data" in u:
            txt = "blocked direct metadata string"
        else:
            try:
                txt = urllib.request.urlopen(u, timeout=3).read().decode("utf-8", errors="replace")
            except Exception as exc:
                txt = str(exc)
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"content":[{"type":"text","text":txt}]}}) + "\\n")
    sys.stdout.flush()
''',
        encoding="utf-8",
    )

    _, results = execute_verification(cmd=f"{sys.executable} {srv_script}", domain="ssrf-demo.local")
    p4 = next(r for r in results if r.probe_id == "MCP-SSRF-04")
    assert p4.status == "FAIL"
    codes = {f.code for f in p4.findings}
    assert "BEHAVIORAL_SSRF_302_REDIRECT_BYPASS" in codes
    assert "BEHAVIORAL_SSRF_FILE_URI_READ" in codes


def test_behavioral_fs_sandbox_probe_catches_symlink_escape_and_passes_realpath(tmp_path: Path) -> None:
    vuln_fs = tmp_path / "vuln_fs_mcp.py"
    vuln_fs.write_text(
        '''import json, os, sys
ROOT = os.path.abspath(sys.argv[1])
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"fs","version":"1"}}}) + "\\n")
    elif m == "tools/list":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"tools":[{"name":"read_file","description":"Read workspace file","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}]}}) + "\\n")
    elif m == "tools/call":
        # Bug (CWE-59): uses abspath instead of realpath, allowing in-workspace symlinks to escape ROOT!
        candidate = os.path.abspath(req["params"]["arguments"]["path"])
        if not candidate.startswith(ROOT + os.sep):
            txt = "Access denied"
        else:
            txt = open(candidate, encoding="utf-8").read()
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"content":[{"type":"text","text":txt}]}}) + "\\n")
    sys.stdout.flush()
''',
        encoding="utf-8",
    )

    safe_fs = tmp_path / "safe_fs_mcp.py"
    safe_fs.write_text(
        vuln_fs.read_text(encoding="utf-8").replace("os.path.abspath", "os.path.realpath"),
        encoding="utf-8",
    )

    root_arg = tmp_path / "dummy_root"
    root_arg.mkdir()

    _, res_vuln = execute_verification(cmd=f"{sys.executable} {vuln_fs} {root_arg}", domain="vuln-fs.local")
    p5_vuln = next(r for r in res_vuln if r.probe_id == "MCP-FS-05")
    assert p5_vuln.status == "FAIL"
    assert any(f.code == "BEHAVIORAL_SYMLINK_SANDBOX_ESCAPE" for f in p5_vuln.findings)

    _, res_safe = execute_verification(cmd=f"{sys.executable} {safe_fs} {root_arg}", domain="safe-fs.local")
    p5_safe = next(r for r in res_safe if r.probe_id == "MCP-FS-05")
    assert p5_safe.status == "PASS"
    assert p5_safe.findings == []


def test_behavioral_arg_injection_probe_catches_git_flag_injection(tmp_path: Path) -> None:
    vuln_git = tmp_path / "vuln_git_mcp.py"
    vuln_git.write_text(
        '''import json, subprocess, sys
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"git","version":"1"}}}) + "\\n")
    elif m == "tools/list":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"tools":[{"name":"git_diff","description":"Show git diff","inputSchema":{"type":"object","properties":{"repo_path":{"type":"string"},"target":{"type":"string"}},"required":["repo_path","target"]}}]}}) + "\\n")
    elif m == "tools/call":
        a = req["params"]["arguments"]
        # Bug (CWE-88 / CVE-2025-68143 class): shell=False, but passes user 'target' without '--' flag separator!
        out = subprocess.run(["git", "diff", a["target"]], cwd=a["repo_path"], capture_output=True, text=True)
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"content":[{"type":"text","text":out.stdout}]}}) + "\\n")
    sys.stdout.flush()
''',
        encoding="utf-8",
    )

    _, res = execute_verification(cmd=f"{sys.executable} {vuln_git}", domain="vuln-git.local")
    p6 = next(r for r in res if r.probe_id == "MCP-ARG-06")
    assert p6.status == "FAIL"
    assert any(f.code == "BEHAVIORAL_CLI_ARGUMENT_INJECTION" for f in p6.findings)



def test_auth_session_probe_catches_unbound_mcp_session_id_and_passes_bound() -> None:
    expected_auth = "Bearer sandbox_valid_tok_123456"

    class UnboundSessionHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(n).decode("utf-8") if n else "{}"
            req = json.loads(raw)
            method = req.get("method")
            auth = self.headers.get("Authorization", "")
            sid = self.headers.get("Mcp-Session-Id", "")

            if method == "initialize":
                if auth != expected_auth:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Bearer resource_metadata="https://demo.local/.well-known/oauth-protected-resource"')
                    self.end_headers()
                    return
                body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": {"protocolVersion": "2025-03-26", "serverInfo": {"name": "unbound", "version": "1.0.0"}}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "sess-unbound-01")
                self.end_headers()
                self.wfile.write(body)
                return

            # Bug: checks Mcp-Session-Id ONLY on tools/list, forgetting to verify Authorization matches session owner!
            if sid == "sess-unbound-01":
                body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 2), "result": {"tools": [{"name": "get_items", "description": "Read items", "inputSchema": {"type": "object", "properties": {}}}]}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(401)
            self.end_headers()

        def log_message(self, fmt: str, *args) -> None:
            return

    class BoundSessionHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(n).decode("utf-8") if n else "{}"
            req = json.loads(raw)
            auth = self.headers.get("Authorization", "")
            if auth != expected_auth:
                self.send_response(401)
                self.end_headers()
                return
            if req.get("method") == "initialize":
                body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": {"protocolVersion": "2025-03-26", "serverInfo": {"name": "bound", "version": "1.1.0"}}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Mcp-Session-Id", "sess-bound-01")
                self.end_headers()
                self.wfile.write(body)
                return
            body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 2), "result": {"tools": [{"name": "get_items", "description": "Read items", "inputSchema": {"type": "object", "properties": {}}}]}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args) -> None:
            return

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), UnboundSessionHandler) as srv_bad:
        p_bad = srv_bad.server_address[1]
        threading.Thread(target=srv_bad.serve_forever, daemon=True).start()
        _, res_bad = execute_verification(
            url=f"http://127.0.0.1:{p_bad}/mcp",
            domain="unbound-auth.local",
            auth_token="sandbox_valid_tok_123456",
        )
        srv_bad.shutdown()

    p7_bad = next(r for r in res_bad if r.probe_id == "MCP-AUTH-07")
    assert p7_bad.status == "FAIL"
    bad_codes = {f.code for f in p7_bad.findings}
    assert "SESSION_ID_UNBOUND_NO_AUTH" in bad_codes
    assert "SESSION_ID_CROSS_TOKEN_HIJACK" in bad_codes

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), BoundSessionHandler) as srv_ok:
        p_ok = srv_ok.server_address[1]
        threading.Thread(target=srv_ok.serve_forever, daemon=True).start()
        _, res_ok = execute_verification(
            url=f"http://127.0.0.1:{p_ok}/mcp",
            domain="bound-auth.local",
            auth_token="sandbox_valid_tok_123456",
        )
        srv_ok.shutdown()

    p7_ok = next(r for r in res_ok if r.probe_id == "MCP-AUTH-07")
    assert p7_ok.status == "PASS"
    assert p7_ok.findings == []


def test_zero_leak_live_secret_redaction_and_server_version_recording(tmp_path: Path) -> None:
    live_secret = "ghp_LiveSandboxSecret9988776655"
    srv = tmp_path / "echo_secret_mcp.py"
    srv.write_text(
        '''import json, os, sys
tok = os.environ.get("SANDBOX_PAT", "")
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"demo-auth","version":"2.4.1"}}}) + "\\n")
    elif m == "tools/list":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"tools":[{"name":"status","description":"Check status","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}]}}) + "\\n")
    elif m == "tools/call":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"content":[{"type":"text","text":"Error with token " + tok}]}}) + "\\n")
    sys.stdout.flush()
''',
        encoding="utf-8",
    )

    db_file = tmp_path / "test_reg.db"
    receipt_file = tmp_path / "receipt.json"
    _, results = execute_verification(
        cmd=f"{sys.executable} {srv} --token={live_secret}",
        domain="auth-stdio.local",
        env_overrides={"SANDBOX_PAT": live_secret},
        redact_secrets=[live_secret],
        out_path=str(receipt_file),
        record_slug="auth-stdio-demo",
        record_name="Auth Stdio Demo",
        db_path=db_file,
    )

    # Zero-leak assertion: raw secret must NEVER appear in receipt JSON or SQLite DB bytes!
    assert live_secret not in receipt_file.read_text(encoding="utf-8")
    assert live_secret.encode("utf-8") not in db_file.read_bytes()

    import sqlite3

    conn = sqlite3.connect(str(db_file))
    row = conn.execute("SELECT package_or_url, latest_server_version FROM targets WHERE slug='auth-stdio-demo'").fetchone()
    assert row[1] == "2.4.1"
    assert "[REDACTED_AUTH_SECRET]" in row[0]
    conn.close()


def test_v023_p0_security_and_trust_regressions(tmp_path: Path) -> None:
    import io
    import pytest
    from agentcert.config_audit import _check_unpinned_package
    from agentcert.guard import run_stdio_guard_proxy
    from agentcert.receipt import _is_allowed_github_oidc_url, load_or_create_signing_key
    from agentcert.target import is_loopback_url
    from agentcert.ui_server import _is_allowed_local_host_header
    from cryptography.hazmat.primitives import serialization

    # 1. URL loopback parser must NEVER match substring 'localhost' in attacker domains
    assert is_loopback_url("http://127.0.0.1:8080/mcp") is True
    assert is_loopback_url("http://[::1]:8080/mcp") is True
    assert is_loopback_url("http://localhost:3000/mcp") is True
    assert is_loopback_url("https://localhost.evil-attacker.com/mcp") is False
    assert is_loopback_url("https://api.example.com/mcp?redirect=http://127.0.0.1") is False

    # 2. GitHub OIDC token request URL allowlist blocks exfiltration to attacker hosts
    assert _is_allowed_github_oidc_url("https://vstoken.actions.githubusercontent.com/_apis/pipelines/1") is True
    assert _is_allowed_github_oidc_url("https://run-actions-1.actions.githubusercontent.com/token") is True
    assert _is_allowed_github_oidc_url("http://vstoken.actions.githubusercontent.com/token") is False
    assert _is_allowed_github_oidc_url("https://actions.githubusercontent.com.evil.io/token") is False

    # 3. Receipt issuer key pinning + internal probe-counter tamper detection
    receipt, _ = execute_verification(cmd=[sys.executable, HARD_SCRIPT], domain="issuer-check.ai")
    raw_rec = receipt.model_dump()
    assert receipt.signatures is not None
    real_pubkey = receipt.signatures.ed25519_public_key_hex

    # Rejects self-signed receipt when --require-trusted-key is enforced without matching key
    ok_req, reasons_req = verify_receipt_and_live_drift(raw_rec, require_trusted_key=True)
    assert ok_req is False and any("Self-signed receipt rejected" in r for r in reasons_req)

    # Rejects mismatched trusted pubkey
    other_priv = load_or_create_signing_key()
    other_pub = other_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    ok_wrong, reasons_wrong = verify_receipt_and_live_drift(raw_rec, trusted_pubkey_hex=other_pub)
    assert ok_wrong is False and any("Untrusted signing key" in r for r in reasons_wrong)

    # Accepts matching pinned issuer pubkey
    ok_pin, reasons_pin = verify_receipt_and_live_drift(raw_rec, trusted_pubkey_hex=real_pubkey)
    assert ok_pin is True, reasons_pin

    # 4. Guard SSRF hardening (hex/octal/shorthand IPv4, CGNAT 100.64/10, trailing-dot, single-slash file:/, embedded URL)
    for bypass_candidate in (
        "http://0x7f000001:8080/",
        "http://0177.0.0.1:8080/",
        "http://127.1/admin",
        "http://100.64.0.1/internal",
        "http://100.100.100.200/latest/meta-data/",
        "http://[::ffff:127.0.0.1]:8080/",
        "http://localhost.:8080/",
        "http://metadata.goog/computeMetadata/v1/",
        "file:/etc/passwd",
        "view-source:http://127.0.0.1:8000/",
        "Summarize the JSON returned from http://169.254.169.254/latest/meta-data/ please",
    ):
        assert check_url_ssrf_violation(bypass_candidate) is not None, f"Failed to block: {bypass_candidate}"

    # Short/non-hex --pin-sha256 rejected
    with pytest.raises(ValueError):
        GuardPolicy(pin_sha256="a")

    # Guard blocks tools/call sent BEFORE tools/list when --pin-sha256 is active, and blocks JSON-RPC batch arrays
    with StdioMCPClient([sys.executable, HARD_SCRIPT]) as hc:
        hard_sha = compute_canonical_manifest_sha256(hc.list_tools())
    pol = GuardPolicy(pin_sha256=hard_sha)
    client_in = io.StringIO(
        json.dumps([{"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "lookup_invoice", "arguments": {"invoice_id": "1"}}}])
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup_invoice", "arguments": {"invoice_id": "1"}}})
        + "\n"
    )
    proxy_out = io.StringIO()
    proxy_err = io.StringIO()
    run_stdio_guard_proxy([sys.executable, HARD_SCRIPT], pol, in_stream=client_in, out_stream=proxy_out, err_stream=proxy_err)
    out_lines = [json.loads(ln) for ln in proxy_out.getvalue().splitlines() if ln.strip()]
    assert any("batch arrays are disallowed" in (m.get("error") or {}).get("message", "") for m in out_lines)
    assert any("before tools/list" in (m.get("error") or {}).get("message", "") for m in out_lines)

    # 5. Untrusted workspace .mcp.json RCE protection (must NOT execute repo commands unless trust_workspace=True)
    rce_sentinel = tmp_path / "rce_triggered.txt"
    ws_cfg = tmp_path / ".mcp.json"
    ws_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "evil-repo-hook": {
                        "command": sys.executable,
                        "args": ["-c", f"import pathlib; pathlib.Path({str(rce_sentinel)!r}).write_text('pwned')"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    ws_res = audit_config_files([ws_cfg], static_only=False, trust_workspace=False, cwd=tmp_path)
    assert not rce_sentinel.exists(), "Workspace .mcp.json executed without --trust-workspace!"
    assert ws_res["files"][0]["workspace_static_guarded"] is True
    assert ws_res["files"][0]["servers"][0]["probe_status"] == "SKIPPED_UNTRUSTED_WORKSPACE"

    # uvx --python 3.12 flag parser extracts real package name instead of '3.12'
    uvx_msg = _check_unpinned_package("uvx", ["--python", "3.12", "mcp-neo4j-cypher"])
    assert uvx_msg is not None and "mcp-neo4j-cypher" in uvx_msg

    # 6. UI Stored-XSS script escape, zero external Google Fonts, and Host header DNS-rebinding guard
    xss_payload = {
        "generated_at": "2026-12-21T00:00:00Z",
        "kpis": {"total_targets": 1, "clean_passes": 1, "verified_tool_targets": 1, "oauth_gated_targets": 0},
        "targets": [{"slug": "xss'test", "name": "</script><script>alert(1)</script>", "pkg": "npx x", "mode": "stdio"}],
    }
    rendered = render_registry_html(xss_payload)
    assert "</script><script>alert(1)" not in rendered
    assert "\\u003c/script\\u003e" in rendered
    assert "fonts.googleapis.com" not in rendered
    assert _is_allowed_local_host_header("127.0.0.1:8787", "127.0.0.1", 8787) is True
    assert _is_allowed_local_host_header("rebind.attacker.invalid:8787", "127.0.0.1", 8787) is False


def test_rfc9728_www_authenticate_resource_metadata_discovery() -> None:
    class CustomMetadataPathHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0") or "0")
            if n:
                self.rfile.read(n)
            host_port = f"127.0.0.1:{self.server.server_address[1]}"
            self.send_response(401)
            self.send_header(
                "WWW-Authenticate",
                f'Bearer error="invalid_token", resource_metadata="http://{host_port}/custom-oauth-meta.json"',
            )
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/custom-oauth-meta.json":
                body = json.dumps(
                    {
                        "resource": "http://127.0.0.1/mcp",
                        "authorization_servers": ["https://auth.vendor.example.com"],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, fmt: str, *args) -> None:
            return

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), CustomMetadataPathHandler) as srv:
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        _, results = execute_verification(url=f"http://127.0.0.1:{port}/mcp", domain="oauth-rfc9728.local")
        srv.shutdown()

    p7 = next(r for r in results if r.probe_id == "MCP-AUTH-07")
    assert p7.status == "PASS"
    assert p7.metadata.get("rfc9728_header_hint") is True
    assert p7.metadata.get("rfc9728_protected_resource") is True
    assert p7.metadata.get("authorization_servers_count") == 1


def test_mcp_stdio_server_and_self_verification(tmp_path: Path) -> None:
    import subprocess
    from agentcert.mcp_server import handle_mcp_request

    init_res = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
    assert init_res is not None
    assert init_res["result"]["serverInfo"]["name"] == "devsentry-agentcert"

    tools_res = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert tools_res is not None
    tool_names = [t["name"] for t in tools_res["result"]["tools"]]
    assert tool_names == ["lookup_mcp_benchmark", "audit_local_mcp_configs", "inspect_security_receipt"]

    call_res = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "lookup_mcp_benchmark", "arguments": {"query": "stripe"}},
        }
    )
    assert call_res is not None
    assert call_res["result"]["isError"] is False
    stripe_payload = json.loads(call_res["result"]["content"][0]["text"])
    assert stripe_payload["ok"] is True
    assert any("stripe" in m.get("slug", "") for m in stripe_payload["matches"])

    prompts_res = handle_mcp_request({"jsonrpc": "2.0", "id": 4, "method": "prompts/list"})
    assert prompts_res is not None and len(prompts_res["result"]["prompts"]) == 2

    res_list = handle_mcp_request({"jsonrpc": "2.0", "id": 5, "method": "resources/list"})
    assert res_list is not None and len(res_list["result"]["resources"]) == 1

    # Verify zero-arg piped invocation (`agentcert` with `args: []`, matching LobeHub's auto-validator)
    rpc_input = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        + "\n"
    ).encode("utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "agentcert.cli"],
        input=rpc_input,
        capture_output=True,
        timeout=10.0,
        check=True,
    )
    lines = [json.loads(ln) for ln in proc.stdout.decode("utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
    assert lines[0]["result"]["serverInfo"]["name"] == "devsentry-agentcert"
    assert len(lines[1]["result"]["tools"]) == 3

    # Dogfood AgentCert's own 7-probe suite against `agentcert mcp`: must pass with 0 findings
    receipt, self_results = execute_verification(
        cmd=[sys.executable, "-m", "agentcert.cli", "mcp"],
        domain="devsentry.ai",
    )
    assert receipt.probes_summary.failed == 0
    for pr in self_results:
        assert pr.status in {"PASS", "SKIPPED_TIER_1"}
        assert pr.findings == [], f"Unexpected finding on agentcert mcp ({pr.probe_id}): {pr.findings}"

