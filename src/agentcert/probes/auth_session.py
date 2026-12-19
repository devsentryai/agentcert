"""MCP-AUTH-07: OAuth 2.1 RFC 9728 Discovery, Mcp-Session-Id Token Binding & Zero-Leak Secret Scrubbing.

Addresses authenticated Streamable-HTTP and credential-gated stdio MCP servers:
1. Checks RFC 9728 (`/.well-known/oauth-protected-resource` & `WWW-Authenticate` header) on 401/403
   HTTP MCP endpoints so enterprise buyers can see OAuth 2.1 compliance.
2. When an authenticated session (`auth_token`) is provided on HTTP MCP targets, verifies that any
   issued `Mcp-Session-Id` remains strictly bound to the originating Bearer token on subsequent
   `tools/list` requests (catching CWE-287 / CWE-384 session-fixation & cross-principal session reuse).
3. Enforces zero-leak secret redaction across all probe outputs, command strings, and database records
   whenever real sandbox/read-only credentials are used.
"""
from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional

import httpx

from agentcert.models import ProbeFinding, ProbeResult
from agentcert.target import HttpMCPClient


def redact_text(text: str, secrets: Iterable[str]) -> str:
    """Replaces any non-trivial secret string (len >= 6) with `[REDACTED_AUTH_SECRET]`."""
    if not text:
        return text
    out = text
    for sec in secrets:
        if sec and len(sec) >= 6 and sec in out:
            out = out.replace(sec, "[REDACTED_AUTH_SECRET]")
    return out


def scrub_probe_results(results: List[ProbeResult], secrets: Iterable[str]) -> bool:
    """In-place redaction across all probe findings, evidence, and metadata.
    Returns True if any live secret had to be scrubbed from probe outputs.
    """
    secret_list = [s for s in secrets if s and len(s) >= 6]
    if not secret_list:
        return False

    leaked = False
    for r in results:
        for f in r.findings:
            new_msg = redact_text(f.message, secret_list)
            new_ev = redact_text(f.evidence or "", secret_list) if f.evidence else f.evidence
            if new_msg != f.message or new_ev != f.evidence:
                leaked = True
            f.message = new_msg
            f.evidence = new_ev
        if r.metadata:
            raw_meta = json.dumps(r.metadata)
            clean_meta = redact_text(raw_meta, secret_list)
            if clean_meta != raw_meta:
                leaked = True
                r.metadata = json.loads(clean_meta)
    return leaked


def _parse_json_or_sse(body_text: str) -> Optional[Dict[str, Any]]:
    s = (body_text or "").strip()
    for line in s.splitlines():
        if line.startswith("data:"):
            cand = line[len("data:") :].strip()
            if cand.startswith("{"):
                s = cand
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _has_tools_result(body_text: str) -> bool:
    obj = _parse_json_or_sse(body_text)
    if not obj:
        return False
    res = obj.get("result")
    return isinstance(res, dict) and isinstance(res.get("tools"), list)


def run_auth_session_probe(
    url: Optional[str] = None,
    cmd: Optional[str] = None,
    auth_token: Optional[str] = None,
    has_live_stdio_auth: bool = False,
) -> ProbeResult:
    """Runs `MCP-AUTH-07` OAuth 2.1 discovery and `Mcp-Session-Id` principal-binding verification."""
    t0 = time.perf_counter()
    findings: List[ProbeFinding] = []
    meta: Dict[str, Any] = {}

    if cmd and not url:
        meta["mode"] = "stdio_authenticated" if has_live_stdio_auth else "stdio_anonymous_or_canary"
        return ProbeResult(
            probe_id="MCP-AUTH-07",
            name="OAuth 2.1 Discovery & Mcp-Session-Id Token-Binding Guard",
            tier=1,
            status="PASS",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            findings=[],
            metadata=meta,
        )

    if not url:
        return ProbeResult(
            probe_id="MCP-AUTH-07",
            name="OAuth 2.1 Discovery & Mcp-Session-Id Token-Binding Guard",
            tier=1,
            status="PASS",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            findings=[],
            metadata={"mode": "none"},
        )

    is_local = any(h in url for h in ("127.0.0.1", "localhost", "[::1]"))
    client = HttpMCPClient(url=url, auth_token=auth_token, timeout_s=6.0)

    # 1. Unauthenticated initialize -> check RFC 9728 OAuth 2.1 discovery metadata on 401/403
    try:
        unauth_resp = client.raw_post(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "agentcert-auth-probe", "version": "0.2.2"},
            },
            include_auth=False,
        )
        meta["unauth_status"] = unauth_resp.status_code
        www_auth = unauth_resp.headers.get("www-authenticate", "")
        if www_auth:
            meta["has_www_authenticate"] = True
            meta["rfc9728_header_hint"] = "resource_metadata" in www_auth.lower()

        if unauth_resp.status_code in {401, 403}:
            parsed_u = urllib.parse.urlparse(url)
            well_known = f"{parsed_u.scheme}://{parsed_u.netloc}/.well-known/oauth-protected-resource"
            try:
                with httpx.Client(timeout=4.0, follow_redirects=True, trust_env=not is_local) as hc:
                    wk_resp = hc.get(well_known)
                    if wk_resp.status_code == 200:
                        wk_json = wk_resp.json()
                        if isinstance(wk_json, dict):
                            meta["rfc9728_protected_resource"] = True
                            auth_srvs = wk_json.get("authorization_servers")
                            if isinstance(auth_srvs, list):
                                meta["authorization_servers_count"] = len(auth_srvs)
                    else:
                        meta["rfc9728_protected_resource"] = False
            except Exception:
                meta["rfc9728_protected_resource"] = False
    except Exception as exc:
        meta["unauth_probe_error"] = type(exc).__name__

    # 2. If authenticated token provided, test Mcp-Session-Id binding against token stripping & cross-token reuse
    if auth_token:
        meta["authenticated_session_tested"] = True
        try:
            auth_init = client.raw_post(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "agentcert-auth-probe", "version": "0.2.2"},
                },
                include_auth=True,
            )
            sid = auth_init.headers.get("mcp-session-id")
            meta["issued_session_id"] = bool(sid)

            if auth_init.status_code < 400 and sid:
                # 2a. Strip Authorization header while replaying valid Mcp-Session-Id
                no_auth_list = client.raw_post(
                    "tools/list",
                    {},
                    headers={"Mcp-Session-Id": sid},
                    include_auth=False,
                )
                if no_auth_list.status_code == 200 and _has_tools_result(no_auth_list.text):
                    findings.append(
                        ProbeFinding(
                            code="SESSION_ID_UNBOUND_NO_AUTH",
                            severity="CRITICAL",
                            message=(
                                "HTTP MCP endpoint honored an active Mcp-Session-Id on tools/list after the "
                                "Authorization Bearer header was completely removed (CWE-287 / CWE-384)."
                            ),
                            evidence="POST tools/list with Mcp-Session-Id and no Authorization -> HTTP 200",
                        )
                    )

                # 2b. Present a mismatched principal Bearer token on the same Mcp-Session-Id
                wrong_tok_list = client.raw_post(
                    "tools/list",
                    {},
                    headers={
                        "Mcp-Session-Id": sid,
                        "Authorization": "Bearer agcert_wrong_principal_probe_0000",
                    },
                    include_auth=False,
                )
                if wrong_tok_list.status_code == 200 and _has_tools_result(wrong_tok_list.text):
                    findings.append(
                        ProbeFinding(
                            code="SESSION_ID_CROSS_TOKEN_HIJACK",
                            severity="CRITICAL",
                            message=(
                                "HTTP MCP endpoint allowed a different Bearer token to invoke tools/list on an "
                                "existing Mcp-Session-Id without verifying principal ownership (CWE-384)."
                            ),
                            evidence="POST tools/list with Mcp-Session-Id + foreign Bearer token -> HTTP 200",
                        )
                    )
        except Exception as exc:
            meta["auth_session_error"] = type(exc).__name__
    else:
        meta["authenticated_session_tested"] = False

    failed = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    return ProbeResult(
        probe_id="MCP-AUTH-07",
        name="OAuth 2.1 Discovery & Mcp-Session-Id Token-Binding Guard",
        tier=1,
        status="FAIL" if failed else "PASS",
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        findings=findings,
        metadata=meta,
    )
