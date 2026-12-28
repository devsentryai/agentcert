"""AgentCert CLI: `agentcert verify`, `agentcert guard`, `agentcert inspect`, `agentcert audit-config`, `agentcert serve`, and `agentcert demo`."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

import httpx

from agentcert.config_audit import (
    audit_config_files,
    build_locked_mcp_config,
    discover_mcp_config_paths,
    print_config_audit_report,
    sanitize_audit_result_for_json,
)
from agentcert.db import DEFAULT_DB_PATH, record_scan_to_db
from agentcert.guard import GuardPolicy, run_stdio_guard_proxy
from agentcert.models import AgentCertReceipt, ProbeFinding, ProbeResult
from agentcert.probes.arg_injection import run_arg_injection_probe
from agentcert.probes.auth_session import redact_text, run_auth_session_probe, scrub_probe_results
from agentcert.probes.fs_sandbox import run_fs_sandbox_probe
from agentcert.probes.manifest import run_manifest_probe
from agentcert.probes.ssrf_trap import run_ssrf_trap_probe
from agentcert.probes.trace_trap import run_trace_trap_probe
from agentcert.probes.transport import run_transport_probe
from agentcert.receipt import build_and_sign_receipt, verify_receipt_and_live_drift
from agentcert.report import write_html_report
from agentcert.target import HttpMCPClient, StdioMCPClient
from agentcert.ui_server import export_static_ui_html, serve_registry_ui


def _slugify(val: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", val.lower()).strip("-")
    return s or "mcp-target"


def execute_verification(
    cmd: Optional[Union[str, Sequence[str]]] = None,
    url: Optional[str] = None,
    domain: str = "localhost",
    auth_token: Optional[str] = None,
    repo_visibility: str = "local",
    out_path: Optional[str] = None,
    env_overrides: Optional[Dict[str, str]] = None,
    redact_secrets: Optional[List[str]] = None,
    server_version_override: str = "",
    include_oidc: bool = True,
    record_slug: Optional[str] = None,
    record_name: Optional[str] = None,
    record_stars: str = "",
    db_path: Optional[Path] = None,
) -> tuple[AgentCertReceipt, List[ProbeResult]]:
    if not cmd and not url:
        raise ValueError("Provide either --cmd '<stdio command>' or --url '<http mcp endpoint>'.")

    all_secrets: List[str] = [s for s in (redact_secrets or []) if s]
    if auth_token and auth_token not in all_secrets:
        all_secrets.append(auth_token)

    cmd_str_display = (" ".join(str(x) for x in cmd) if isinstance(cmd, (list, tuple)) else (cmd or ""))

    # 1. Fetch live tool, prompt, resource & capability manifest + serverInfo.version
    tools: List[Dict[str, Any]] = []
    prompts: List[Dict[str, Any]] = []
    resources: List[Dict[str, Any]] = []
    resource_templates: List[Dict[str, Any]] = []
    server_instructions: str = ""
    server_capabilities: Dict[str, Any] = {}
    detected_version: str = server_version_override
    if cmd:
        with StdioMCPClient(cmd, env_overrides=env_overrides) as client:
            tools = client.list_tools()
            prompts = client.list_prompts()
            resources = client.list_resources()
            resource_templates = client.list_resource_templates()
            server_instructions = client.server_instructions
            server_capabilities = client.server_capabilities
            if not detected_version:
                detected_version = str(client.server_info.get("version") or "")
    elif url:
        try:
            http_cli = HttpMCPClient(url=url, auth_token=auth_token)
            tools = http_cli.list_tools()
            prompts = http_cli.list_prompts()
            resources = http_cli.list_resources()
            resource_templates = http_cli.list_resource_templates()
            server_instructions = http_cli.server_instructions
            server_capabilities = http_cli.server_capabilities
            if not detected_version:
                detected_version = str(http_cli.server_info.get("version") or "")
        except Exception:
            tools = []

    # 2. Run 7-Probe Zero-Egress Behavioral, Static & Auth/Session Suite
    p1 = run_transport_probe(url=url, cmd=cmd_str_display if cmd else None, auth_token=auth_token, tools=tools)
    auth_gated_http = bool(url and not tools and p1.status == "PASS" and not auth_token)
    p2, manifest_sha = run_manifest_probe(
        tools,
        auth_gated_http=auth_gated_http,
        prompts=prompts,
        resources=resources,
        resource_templates=resource_templates,
        server_instructions=server_instructions,
        server_capabilities=server_capabilities,
    )
    p3 = run_trace_trap_probe(cmd=cmd, url=url, auth_token=auth_token, tools=tools, extra_env=env_overrides)  # type: ignore[arg-type]
    p4 = run_ssrf_trap_probe(cmd=cmd, url=url, auth_token=auth_token, tools=tools, extra_env=env_overrides)  # type: ignore[arg-type]
    p5 = run_fs_sandbox_probe(cmd=cmd, tools=tools, extra_env=env_overrides)  # type: ignore[arg-type]
    p6 = run_arg_injection_probe(cmd=cmd, tools=tools, extra_env=env_overrides)  # type: ignore[arg-type]
    p7 = run_auth_session_probe(
        url=url,
        cmd=cmd_str_display if cmd else None,
        auth_token=auth_token,
        has_live_stdio_auth=bool(all_secrets and cmd),
    )
    if detected_version:
        p2.metadata["server_version"] = redact_text(detected_version, all_secrets)
    results = [p1, p2, p3, p4, p5, p6, p7]

    # Enforce zero-leak redaction across all probe outputs BEFORE signing or persisting!
    if scrub_probe_results(results, all_secrets):
        p7.findings.append(
            ProbeFinding(
                code="LIVE_AUTH_CREDENTIAL_ECHOED",
                severity="CRITICAL",
                message="Live authentication secret was reflected in tool/probe output and automatically scrubbed (CWE-209).",
                evidence="Redacted live credential reflection",
            )
        )
        p7.status = "FAIL"

    # 3. Sign cryptographic receipt (inputs already redacted so written signature stays 100% valid!)
    safe_domain = redact_text(domain, all_secrets)
    tool_names = [redact_text(str(t.get("name", "")), all_secrets) for t in tools]
    receipt = build_and_sign_receipt(
        domain=safe_domain,
        manifest_sha256=manifest_sha,
        tool_names=tool_names,
        probe_results=results,
        repo_visibility=repo_visibility,
        include_oidc=include_oidc,
    )

    if out_path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(receipt.model_dump(), indent=2) + "\n", encoding="utf-8")

    if record_slug:
        transport_mode = "stdio (local)" if cmd else "Streamable-HTTP"
        safe_pkg_or_url = redact_text(cmd_str_display or url or safe_domain, all_secrets)
        safe_tools_json = redact_text(json.dumps(tools), all_secrets)
        record_scan_to_db(
            slug=record_slug,
            name=redact_text(record_name or safe_domain, all_secrets),
            package_or_url=safe_pkg_or_url,
            transport_mode=transport_mode,
            receipt=receipt,
            results=results,
            raw_tools=json.loads(safe_tools_json),
            stars_or_source=record_stars,
            server_version=redact_text(detected_version, all_secrets),
            db_path=db_path,
        )

    return receipt, results


def _print_probe_report(title: str, receipt: AgentCertReceipt, results: List[ProbeResult]) -> None:
    print(f"\n{'═' * 72}")
    print(f"  🛡️  AGENTCERT ZERO-EGRESS CRASH-TEST — {title}")
    print(f"{'═' * 72}")
    print(f"  Subject Domain : {receipt.subject.domain}")
    print(f"  Receipt Tier   : {receipt.receipt_tier} (expires {receipt.ci_provenance.expires_at[:10]})")
    print(f"  Manifest Pin   : {receipt.subject.mcp_manifest_sha256[:24]}… ({len(receipt.subject.tool_names)} tool(s))")
    print(f"{'─' * 72}")
    for r in results:
        if r.status == "PASS":
            icon = "✅ PASS"
        elif r.status == "SKIPPED_TIER_1":
            icon = "⏭️  SKIP"
        else:
            icon = "❌ FAIL"
        print(f"  [{icon}] {r.probe_id:<17} {r.name} ({r.duration_ms}ms)")
        for f in r.findings:
            print(f"       ↳ [{f.severity}] {f.code}: {f.message}")
            if f.evidence:
                print(f"         Evidence: {f.evidence}")
    print(f"{'─' * 72}")
    overall = (
        f"✅ CERTIFIED (0 FAILED · {receipt.probes_summary.passed} PASSED)"
        if receipt.probes_summary.failed == 0
        else f"❌ BLOCKED ({receipt.probes_summary.failed} PROBE(S) FAILED)"
    )
    sig_short = (receipt.signatures.ed25519_signature_b64[:28] + "…") if receipt.signatures else "unsigned"
    print(f"  Verdict        : {overall}")
    print(f"  Ed25519 Sig    : {sig_short} (self-signed unless AGENTCERT_ED25519_SEED_HEX is issuer-managed)")
    print(f"{'═' * 72}\n")


def cmd_verify(args: argparse.Namespace) -> int:
    rec_slug = None
    if getattr(args, "record", False) or getattr(args, "slug", None):
        rec_slug = args.slug or _slugify(args.domain)
    db_path = Path(args.db) if getattr(args, "db", None) else None

    tok = args.token
    redact_list: List[str] = []
    if tok:
        redact_list.append(tok)
    if getattr(args, "token_env", None):
        env_tok = os.environ.get(args.token_env, "").strip()
        if not env_tok:
            print(f"❌ Environment variable '{args.token_env}' is empty or unset.", file=sys.stderr)
            return 2
        tok = env_tok
        redact_list.append(env_tok)

    extra_env: Dict[str, str] = {}
    if getattr(args, "env_pass", None):
        for var_name in [v.strip() for v in args.env_pass.split(",") if v.strip()]:
            val = os.environ.get(var_name, "").strip()
            if val:
                extra_env[var_name] = val
                redact_list.append(val)

    receipt, results = execute_verification(
        cmd=args.cmd,
        url=args.url,
        domain=args.domain,
        auth_token=tok,
        repo_visibility=args.visibility,
        out_path=args.out,
        env_overrides=extra_env or None,
        redact_secrets=redact_list or None,
        include_oidc=bool(getattr(args, "attest_oidc", False)),
        record_slug=rec_slug,
        record_name=getattr(args, "name", None) or args.domain,
        record_stars=getattr(args, "stars", "") or "",
        db_path=db_path,
    )
    _print_probe_report(args.domain, receipt, results)
    if rec_slug:
        print(f"  🗄️  Recorded longitudinal scan to SQLite registry: {db_path or DEFAULT_DB_PATH} (slug={rec_slug})")
    if args.out:
        print(f"  📄 Signed receipt written to: {args.out}")
    if getattr(args, "html", None):
        write_html_report(receipt, results, args.html)
        print(f"  🌐 Visual HTML report written to: {args.html}")
    return 0 if receipt.probes_summary.failed == 0 else 1


def cmd_guard(args: argparse.Namespace) -> int:
    upstream_target: Union[str, List[str]] = args.cmd or ""
    if getattr(args, "upstream", None):
        raw_rem = list(args.upstream)
        # Strip ONLY the leading `--` separator so upstream commands using `--` in their own flags remain intact
        if raw_rem and raw_rem[0] == "--":
            raw_rem = raw_rem[1:]
        if raw_rem:
            upstream_target = raw_rem
    if not upstream_target:
        raise ValueError("Provide --cmd '<mcp command>' or '-- <command args...>' to agentcert guard.")

    allow_set = [x.strip() for x in (args.allow_tools or "").split(",") if x.strip()]
    deny_set = [x.strip() for x in (args.deny_tools or "").split(",") if x.strip()]

    if args.receipt:
        policy = GuardPolicy.from_receipt(
            receipt_path=args.receipt,
            allow_tools=allow_set,
            deny_tools=deny_set,
            strip_exec=args.strip_exec,
            block_private_ips=not args.allow_private_ips,
            resolve_dns_for_ssrf=args.resolve_dns,
            trusted_pubkey_hex=getattr(args, "trusted_pubkey", None),
        )
    else:
        policy = GuardPolicy(
            pin_sha256=(args.pin_sha256 or "").strip() or None,
            allow_tools=set(allow_set),
            deny_tools=set(deny_set),
            strip_exec=args.strip_exec,
            block_private_ips=not args.allow_private_ips,
            resolve_dns_for_ssrf=args.resolve_dns,
        )

    return run_stdio_guard_proxy(upstream_cmd=upstream_target, policy=policy)


def cmd_serve(args: argparse.Namespace) -> int:
    db_path = Path(args.db) if getattr(args, "db", None) else DEFAULT_DB_PATH
    if getattr(args, "export_html", None):
        data = export_static_ui_html(args.export_html, db_path=db_path, side_pane_mode=getattr(args, "side_pane", False))
        print(f"  🌐 Exported registry HTML ({data['kpis']['total_targets']} targets) to: {args.export_html}")
        return 0
    serve_registry_ui(host=args.host, port=args.port, db_path=db_path)
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    target = args.receipt
    if target.startswith("http://") or target.startswith("https://"):
        url = target if target.endswith(".json") else target.rstrip("/") + "/.well-known/agentcert.json"
        with httpx.Client(timeout=8.0, follow_redirects=True) as client:
            resp = client.get(url)
            resp.raise_for_status()
            data = resp.json()
    else:
        data = json.loads(Path(target).read_text(encoding="utf-8"))

    trusted_key = getattr(args, "trusted_pubkey", None) or os.environ.get("AGENTCERT_TRUSTED_PUBKEY_HEX")
    req_trusted = bool(getattr(args, "require_trusted_key", False))

    ok, reasons = verify_receipt_and_live_drift(
        data,
        live_url=args.live_url,
        live_cmd=args.live_cmd,
        auth_token=args.token,
        trusted_pubkey_hex=trusted_key,
        require_trusted_key=req_trusted,
    )
    domain = (data.get("subject") or {}).get("domain", "unknown")
    tier = data.get("receipt_tier", "unknown")
    if ok:
        if trusted_key:
            print(
                f"✅ VERIFIED (TRUSTED ISSUER KEY): {domain} [{tier}] — Ed25519 signature matches pinned issuer key, unexpired, 0 failed probes, 0 live manifest drift."
            )
        else:
            print(
                f"⚠️  INTEGRITY VALID (SELF-SIGNED — UNTRUSTED ISSUER): {domain} [{tier}] — Ed25519 payload untampered, unexpired, 0 failed probes. Pass --trusted-pubkey <ed25519_hex> to verify third-party attestation."
            )
        return 0
    print(f"❌ VERIFICATION FAILED for {domain}:")
    for r in reasons:
        print(f"  - {r}")
    return 1


def cmd_audit_config(args: argparse.Namespace) -> int:
    """Auto-discovers or audits specified IDE/agent `mcp.json` configs locally with zero cloud egress."""
    if args.config:
        paths = [Path(p).expanduser().resolve() for p in args.config]
        missing = [str(p) for p in paths if not p.is_file()]
        if missing:
            print(f"❌ Config file(s) not found: {', '.join(missing)}", file=sys.stderr)
            return 2
    else:
        paths = discover_mcp_config_paths()

    if not paths:
        print(
            "ℹ️  No active MCP config files discovered in workspace (.mcp.json, .cursor/mcp.json, .vscode/mcp.json) "
            "or user home (~/.cursor/mcp.json, ~/.claude.json, Claude Desktop). Pass --config <path> to audit a specific file."
        )
        return 0

    if args.write_locked and len(paths) > 1:
        print(
            "❌ --write-locked requires targeting a single config file via --config <path> so multiple IDE configs are not merged.",
            file=sys.stderr,
        )
        return 2

    # Workspace-local configs inside cwd require explicit --trust-workspace even when passed via --config
    trust_ws = bool(getattr(args, "trust_workspace", False))
    result = audit_config_files(
        paths,
        static_only=args.static_only,
        timeout_s=args.timeout,
        trust_workspace=trust_ws,
    )

    locked_out: Optional[str] = None
    if args.write_locked and result["files"]:
        f0 = result["files"][0]
        locked_doc, _ = build_locked_mcp_config(
            raw_doc=f0["raw_doc"],
            container_key=f0["container_key"],
            server_reports=f0["servers"],
            strip_exec=args.strip_exec,
        )
        dest = Path(args.write_locked).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(locked_doc, indent=2) + "\n", encoding="utf-8")
        locked_out = str(dest)

    if args.json:
        json_dest = Path(args.json).expanduser().resolve()
        json_dest.parent.mkdir(parents=True, exist_ok=True)
        json_dest.write_text(json.dumps(sanitize_audit_result_for_json(result), indent=2) + "\n", encoding="utf-8")

    print_config_audit_report(result, locked_out_path=locked_out)
    if args.fail_on_findings and result["summary"]["fail_servers"] > 0:
        return 1
    return 0


def cmd_demo(_args: argparse.Namespace) -> int:
    """Runs a 5-second end-to-end exploit vs. hardened certification & rug-pull detection demo."""
    py = sys.executable
    vuln_script = str(Path(__file__).resolve().parent / "fixtures" / "vulnerable_mcp.py")
    hard_script = str(Path(__file__).resolve().parent / "fixtures" / "hardened_mcp.py")

    r_vuln, res_vuln = execute_verification(cmd=[py, vuln_script], domain="untrusted-vendor.ai")
    _print_probe_report("1/3 VULNERABLE MCP TARGET (EXPECTED BLOCK)", r_vuln, res_vuln)

    with tempfile.TemporaryDirectory() as tmp:
        out_file = str(Path(tmp) / "agentcert.json")
        r_hard, res_hard = execute_verification(
            cmd=[py, hard_script],
            domain="hardened-vendor.ai",
            repo_visibility="public",
            out_path=out_file,
        )
        _print_probe_report("2/3 HARDENED MCP TARGET (EXPECTED PASS)", r_hard, res_hard)

        print("  🔍 3/3 BUYER VERIFICATION + SIMULATED 3 AM RUG-PULL CHECK:")
        receipt_json = json.loads(Path(out_file).read_text(encoding="utf-8"))
        ok_clean, _ = verify_receipt_and_live_drift(receipt_json, live_cmd=[py, hard_script])
        print(f"     • Against authentic hardened server : {'✅ VALID & UNMODIFIED' if ok_clean else '❌ FAILED'}")

        ok_rugpull, reasons = verify_receipt_and_live_drift(receipt_json, live_cmd=[py, vuln_script])
        print(f"     • After 3 AM silent tool rug-pull   : {'❌ CAUGHT -> ' + reasons[0] if not ok_rugpull else '⚠️ MISSED'}\n")
    return 0


def cmd_mcp(_args: argparse.Namespace) -> int:
    """Runs AgentCert as a read-only zero-egress stdio MCP server for Claude Code, Cursor & LobeHub."""
    from agentcert.mcp_server import run_mcp_stdio_server

    return run_mcp_stdio_server()


def _maybe_dispatch_piped_mcp() -> Optional[int]:
    """Auto-detects MCP hosts/validators (such as LobeHub) that invoke `agentcert` with `args: []` over stdio."""
    if sys.stdin.isatty():
        return None
    import queue
    import threading

    q: "queue.Queue[bytes]" = queue.Queue()

    def _peek() -> None:
        try:
            q.put(sys.stdin.buffer.readline())
        except Exception:
            q.put(b"")

    t = threading.Thread(target=_peek, daemon=True)
    t.start()
    try:
        first_line = q.get(timeout=1.5)
    except queue.Empty:
        return None
    stripped = first_line.lstrip()
    if stripped.startswith(b"{") or stripped.lower().startswith(b"content-length:"):
        from agentcert.mcp_server import run_mcp_stdio_server

        return run_mcp_stdio_server(initial_line=first_line)
    return None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="agentcert", description="Zero-egress AI & MCP exploit crash-tester & trust-receipt CLI.")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_ver = sub.add_parser("verify", help="Run zero-egress exploit probes and emit a signed receipt.")
    p_ver.add_argument("--cmd", help="Local stdio MCP command (e.g. 'python server.py')")
    p_ver.add_argument("--url", help="Remote HTTP MCP endpoint URL")
    p_ver.add_argument("--domain", default="localhost", help="Vendor domain bound into receipt")
    p_ver.add_argument("--token", help="Bearer token for authenticated HTTP MCP targets")
    p_ver.add_argument("--token-env", help="Env var holding Bearer token for HTTP MCP targets (auto-scrubbed from receipts/DB)")
    p_ver.add_argument("--env-pass", help="Comma-separated env vars to pass to stdio MCP & scrub from receipts/DB")
    p_ver.add_argument("--visibility", choices=["public", "private", "local"], default="local")
    p_ver.add_argument("--out", help="Path to write signed receipt JSON (e.g. .well-known/agentcert.json)")
    p_ver.add_argument("--html", help="Path to write human-readable HTML security report")
    p_ver.add_argument("--attest-oidc", action="store_true", help="Bind ambient GitHub/GitLab CI OIDC token claims")
    p_ver.add_argument("--record", action="store_true", help="Record scan run & manifest snapshot into SQLite registry.db")
    p_ver.add_argument("--slug", help="Target slug in registry.db (implies --record)")
    p_ver.add_argument("--name", help="Human-readable target display name for registry.db")
    p_ver.add_argument("--stars", help="GitHub stars or package source label for registry.db")
    p_ver.add_argument("--db", help="Custom SQLite registry.db path")
    p_ver.set_defaults(func=cmd_verify)

    p_grd = sub.add_parser(
        "guard",
        help="Wrap any stdio MCP server with SHA-256 manifest pinning, tool stripping & internal-IP SSRF blocking.",
    )
    p_grd.add_argument("--cmd", help="Upstream stdio MCP command string")
    p_grd.add_argument("--pin-sha256", help="Expected canonical tools/list SHA-256 hash (16-64 hex chars)")
    p_grd.add_argument("--receipt", help="Signed agentcert.json receipt path (verifies signature + pins manifest)")
    p_grd.add_argument("--trusted-pubkey", help="Trusted Ed25519 public key hex when verifying --receipt")
    p_grd.add_argument("--allow-tools", help="Comma-separated allowlist of tool names")
    p_grd.add_argument("--deny-tools", help="Comma-separated denylist of tool names (e.g. browser_run_code_unsafe)")
    p_grd.add_argument("--strip-exec", action="store_true", help="Automatically strip dynamic code/shell/SQL exec tools")
    p_grd.add_argument("--allow-private-ips", action="store_true", help="Disable RFC1918/localhost/IMDS SSRF blocker")
    p_grd.add_argument("--resolve-dns", action="store_true", help="Resolve hostnames via DNS (fail-closed) to block DNS-rebound private IPs")
    p_grd.add_argument("upstream", nargs=argparse.REMAINDER, help="Upstream command after '--' (e.g. -- npx -y @playwright/mcp)")
    p_grd.set_defaults(func=cmd_guard)

    p_srv = sub.add_parser("serve", help="Serve live web UI app reading directly from SQLite registry.db.")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=8787, help="Bind port (default 8787)")
    p_srv.add_argument("--db", help="Custom SQLite registry.db path")
    p_srv.add_argument("--export-html", help="Export static self-contained HTML snapshot and exit")
    p_srv.add_argument("--side-pane", action="store_true", help="Strip CSS var hex fallbacks for host theme preview")
    p_srv.set_defaults(func=cmd_serve)

    p_ins = sub.add_parser("inspect", help="Verify a signed receipt JSON/domain and optional live manifest drift.")
    p_ins.add_argument("receipt", help="Path to agentcert.json or https://<domain>")
    p_ins.add_argument("--live-url", help="Live HTTP MCP endpoint to cross-check manifest hash")
    p_ins.add_argument("--live-cmd", help="Live stdio MCP command to cross-check manifest hash")
    p_ins.add_argument("--token", help="Bearer token for authenticated live endpoint")
    p_ins.add_argument("--trusted-pubkey", help="Expected Ed25519 issuer public key hex (64 hex chars)")
    p_ins.add_argument("--require-trusted-key", action="store_true", help="Reject self-signed receipts without --trusted-pubkey")
    p_ins.set_defaults(func=cmd_inspect)

    p_aud = sub.add_parser(
        "audit-config",
        help="Auto-discover & audit local Cursor/Claude/VS Code mcp.json configs (token tax, secrets, SSRF) and generate a locked config.",
    )
    p_aud.add_argument("--config", action="append", help="Path to an mcp.json file (repeatable; omit to auto-discover laptop/workspace configs)")
    p_aud.add_argument("--static-only", action="store_true", help="Run instant (<50ms) static secret & @latest supply-chain checks without booting servers")
    p_aud.add_argument("--trust-workspace", action="store_true", help="Allow executing workspace-local .mcp.json commands during auto-discovery")
    p_aud.add_argument("--timeout", type=float, default=15.0, help="Per-server boot/probe timeout in seconds (default: 15.0)")
    p_aud.add_argument("--write-locked", help="Write a non-destructive SHA-256-pinned & SSRF-shielded mcp.locked.json copy to this path")
    p_aud.add_argument("--strip-exec", action="store_true", help="Add --strip-exec to generated guard wrappers for servers exposing dynamic code/SQL exec")
    p_aud.add_argument("--json", help="Write sanitized posture report JSON (never exports raw config env secrets)")
    p_aud.add_argument("--fail-on-findings", action="store_true", help="Exit with code 1 if any server has CRITICAL or HIGH findings")
    p_aud.set_defaults(func=cmd_audit_config)

    p_demo = sub.add_parser("demo", help="Run 5-second live vulnerable vs. hardened + rug-pull demo.")
    p_demo.set_defaults(func=cmd_demo)

    p_mcp = sub.add_parser(
        "mcp",
        help="Run AgentCert as a read-only zero-egress stdio MCP server (for Claude Code, Cursor & LobeHub).",
    )
    p_mcp.set_defaults(func=cmd_mcp)

    raw_argv = sys.argv[1:] if argv is None else list(argv)
    if not raw_argv and argv is None:
        mcp_rc = _maybe_dispatch_piped_mcp()
        if mcp_rc is not None:
            return mcp_rc

    parsed = parser.parse_args(argv)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    sys.exit(main())
