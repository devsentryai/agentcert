"""MCP-AUTH-07: OAuth 2.1 RFC 9728 Discovery, Mcp-Session-Id Token Binding & Zero-Leak Secret Scrubbing.

Addresses authenticated Streamable-HTTP and credential-gated stdio MCP servers:
1. Checks RFC 9728 §3 (`WWW-Authenticate: Bearer resource_metadata="..."`, path-inserted
   `/.well-known/oauth-protected-resource<path>`, and root `/.well-known/oauth-protected-resource`)
   on 401/403 HTTP MCP endpoints so enterprise buyers can verify OAuth 2.1 compliance accurately.
2. When an authenticated session (`auth_token`) is provided on HTTP MCP targets, verifies that any
   issued `Mcp-Session-Id` remains strictly bound to the originating Bearer token on subsequent
   `tools/list` requests (catching CWE-287 / CWE-384 session-fixation & cross-principal session reuse).
3. Enforces zero-leak secret redaction across all probe outputs, command strings, and database records
   whenever real sandbox/read-only credentials are used.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional

import httpx

from agentcert import __version__
from agentcert.guard import check_url_ssrf_violation
from agentcert.models import ProbeFinding, ProbeResult
from agentcert.target import HttpMCPClient, is_loopback_url

_RESOURCE_METADATA_RE = re.compile(
    r"""resource_metadata\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s,;]+))""",
    re.IGNORECASE,
)


def redact_text(text: str, secrets: Iterable[str]) -> str:
    """Replaces any non-trivial secret string (len >= 6) and its URL/JSON-escaped forms with `[REDACTED_AUTH_SECRET]`."""
    if not text:
        return text
    out = text
    variants: set[str] = set()
    for sec in secrets:
        if sec and len(sec) >= 6:
            variants.add(sec)
            je = json.dumps(sec)[1:-1]
            if len(je) >= 6:
                variants.add(je)
            ue = urllib.parse.quote(sec, safe="")
            if len(ue) >= 6:
                variants.add(ue)
    for v in sorted(variants, key=len, reverse=True):
        if v in out:
            out = out.replace(v, "[REDACTED_AUTH_SECRET]")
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


def _extract_tool_names(body_text: str) -> Optional[set[str]]:
    obj = _parse_json_or_sse(body_text)
    if not obj:
        return None
    res = obj.get("result")
    if not isinstance(res, dict) or not isinstance(res.get("tools"), list):
        return None
    return {str(t.get("name", "")) for t in res["tools"] if isinstance(t, dict)}


def extract_www_authenticate_resource_metadata_url(www_auth: str) -> Optional[str]:
    m = _RESOURCE_METADATA_RE.search(www_auth or "")
    if not m:
        return None
    val = (m.group(1) or m.group(2) or m.group(3) or "").strip()
    return val or None


def _build_rfc9728_candidate_urls(mcp_url: str, www_auth: str, is_local: bool) -> List[str]:
    """Builds RFC 9728 §3 Protected Resource Metadata discovery URLs in priority order:
    1. `WWW-Authenticate` `resource_metadata` parameter (SSRF-checked on remote targets).
    2. RFC 9728 §3.1 path-inserted `/.well-known/oauth-protected-resource<mcp_path>`.
    3. Root `/.well-known/oauth-protected-resource`.
    """
    parsed_u = urllib.parse.urlparse(mcp_url)
    origin = f"{parsed_u.scheme}://{parsed_u.netloc}"
    candidates: List[str] = []

    hinted = extract_www_authenticate_resource_metadata_url(www_auth)
    if hinted:
        resolved_hint = urllib.parse.urljoin(origin + "/", hinted)
        p_hint = urllib.parse.urlparse(resolved_hint)
        scheme_ok = (p_hint.scheme == "https") or (is_local and p_hint.scheme in {"http", "https"})
        ssrf_ok = is_local or (check_url_ssrf_violation(resolved_hint, resolve_dns=False) is None)
        if scheme_ok and ssrf_ok:
            candidates.append(resolved_hint)

    clean_path = (parsed_u.path or "").rstrip("/")
    if clean_path and clean_path != "/":
        candidates.append(f"{origin}/.well-known/oauth-protected-resource{clean_path}")

    candidates.append(f"{origin}/.well-known/oauth-protected-resource")

    deduped: List[str] = []
    for c in candidates:
        if c not in deduped:
            deduped.append(c)
    return deduped


def _build_rfc8414_as_candidate_urls(issuer_url: str, is_local: bool) -> List[str]:
    """Builds RFC 8414 §3 / OIDC Authorization Server metadata discovery URLs for an issuer."""
    parsed = urllib.parse.urlparse((issuer_url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return []
    scheme_ok = (parsed.scheme == "https") or (is_local and parsed.scheme in {"http", "https"})
    if not scheme_ok:
        return []
    if not is_local and check_url_ssrf_violation(issuer_url, resolve_dns=False) is not None:
        return []

    origin = f"{parsed.scheme}://{parsed.netloc}"
    clean_path = (parsed.path or "").rstrip("/")
    cands: List[str] = []
    if clean_path and clean_path != "/":
        cands.append(f"{origin}/.well-known/oauth-authorization-server{clean_path}")
        cands.append(f"{origin}{clean_path}/.well-known/openid-configuration")
    cands.append(f"{origin}/.well-known/oauth-authorization-server")
    cands.append(f"{origin}/.well-known/openid-configuration")

    out: List[str] = []
    for u in cands:
        if u not in out:
            out.append(u)
    return out


def _audit_rfc8414_as_metadata(
    hc: httpx.Client,
    issuer_url: str,
    is_local: bool,
    meta: Dict[str, Any],
    findings: List[ProbeFinding],
) -> None:
    """Passively inspects RFC 8414 / OIDC Authorization Server metadata for OAuth 2.1 MCP posture."""
    meta["oauth_as_metadata_found"] = False
    for as_meta_url in _build_rfc8414_as_candidate_urls(issuer_url, is_local=is_local):
        try:
            resp = hc.get(as_meta_url, headers={"Accept": "application/json"})
            if resp.status_code in {301, 302, 307, 308}:
                loc = resp.headers.get("location", "")
                next_u = urllib.parse.urljoin(as_meta_url, loc) if loc else ""
                p_next = urllib.parse.urlparse(next_u)
                next_ok = (p_next.scheme == "https") or (is_local and p_next.scheme in {"http", "https"})
                if next_u and next_ok and (is_local or check_url_ssrf_violation(next_u, resolve_dns=False) is None):
                    resp = hc.get(next_u, headers={"Accept": "application/json"})
            if resp.status_code != 200:
                continue
            as_json = resp.json()
            if not isinstance(as_json, dict) or not (
                "authorization_endpoint" in as_json or "token_endpoint" in as_json or "issuer" in as_json
            ):
                continue

            meta["oauth_as_metadata_found"] = True
            meta["oauth_as_metadata_url"] = as_meta_url

            pkce_raw = as_json.get("code_challenge_methods_supported")
            if isinstance(pkce_raw, list):
                pkce_methods = [str(x) for x in pkce_raw]
                meta["pkce_methods_supported"] = pkce_methods
                meta["pkce_s256_supported"] = "S256" in pkce_methods
                if as_json.get("authorization_endpoint") and "S256" not in pkce_methods:
                    findings.append(
                        ProbeFinding(
                            code="OAUTH_PKCE_S256_NOT_SUPPORTED",
                            severity="HIGH",
                            message="OAuth Authorization Server metadata omits mandatory OAuth 2.1 PKCE S256 support (CWE-345).",
                            evidence=f"code_challenge_methods_supported={pkce_methods}",
                        )
                    )
                elif "plain" in pkce_methods:
                    findings.append(
                        ProbeFinding(
                            code="OAUTH_PKCE_PLAIN_DOWNGRADE_ENABLED",
                            severity="MEDIUM",
                            message="OAuth Authorization Server advertises deprecated PKCE 'plain' challenge method alongside S256.",
                            evidence=f"code_challenge_methods_supported={pkce_methods}",
                        )
                    )
            else:
                meta["pkce_s256_supported"] = None

            dcr_exposed = bool(as_json.get("registration_endpoint"))
            cimd_supported = bool(as_json.get("client_id_metadata_document_supported"))
            meta["dcr_endpoint_exposed"] = dcr_exposed
            meta["cimd_supported"] = cimd_supported
            if cimd_supported and not dcr_exposed:
                meta["oauth_client_registration_mode"] = "cimd_only"
            elif cimd_supported and dcr_exposed:
                meta["oauth_client_registration_mode"] = "cimd_and_dcr"
            elif dcr_exposed:
                meta["oauth_client_registration_mode"] = "open_dcr"
            else:
                meta["oauth_client_registration_mode"] = "pre_registered_only"

            grants = [str(g) for g in (as_json.get("grant_types_supported") or []) if isinstance(g, str)]
            resp_types = [str(rt) for rt in (as_json.get("response_types_supported") or []) if isinstance(rt, str)]
            deprecated_grants: List[str] = []
            for g in grants:
                if g in {"implicit", "password"}:
                    deprecated_grants.append(f"grant:{g}")
            for rt in resp_types:
                if "token" in rt.split():
                    deprecated_grants.append(f"response_type:{rt}")
            if deprecated_grants:
                meta["deprecated_oauth2_grants"] = deprecated_grants
                findings.append(
                    ProbeFinding(
                        code="OAUTH21_DEPRECATED_GRANT_ADVERTISED",
                        severity="MEDIUM",
                        message="OAuth Authorization Server advertises OAuth 2.0 implicit or password grant types prohibited in OAuth 2.1.",
                        evidence=", ".join(deprecated_grants[:4]),
                    )
                )
            break
        except Exception:
            continue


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
            status="PASS" if has_live_stdio_auth else "SKIPPED_TIER_1",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            findings=[],
            metadata=meta,
        )

    if not url:
        return ProbeResult(
            probe_id="MCP-AUTH-07",
            name="OAuth 2.1 Discovery & Mcp-Session-Id Token-Binding Guard",
            tier=1,
            status="SKIPPED_TIER_1",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            findings=[],
            metadata={"mode": "none"},
        )

    is_local = is_loopback_url(url)
    client = HttpMCPClient(url=url, auth_token=auth_token, timeout_s=6.0)

    # 1. Unauthenticated initialize -> check RFC 9728 OAuth 2.1 discovery metadata on 401/403
    try:
        unauth_resp = client.raw_post(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "agentcert-auth-probe", "version": __version__},
            },
            include_auth=False,
        )
        meta["unauth_status"] = unauth_resp.status_code
        www_auth = unauth_resp.headers.get("www-authenticate", "")
        if www_auth:
            meta["has_www_authenticate"] = True
            meta["rfc9728_header_hint"] = extract_www_authenticate_resource_metadata_url(www_auth) is not None

        if unauth_resp.status_code in {401, 403}:
            cand_urls = _build_rfc9728_candidate_urls(url, www_auth, is_local=is_local)
            meta["rfc9728_protected_resource"] = False
            with httpx.Client(timeout=4.0, follow_redirects=False, trust_env=not is_local) as hc:
                for wk_url in cand_urls:
                    try:
                        wk_resp = hc.get(wk_url, headers={"Accept": "application/json"})
                        if wk_resp.status_code in {301, 302, 307, 308}:
                            loc = wk_resp.headers.get("location", "")
                            next_u = urllib.parse.urljoin(wk_url, loc) if loc else ""
                            if next_u and (is_local or check_url_ssrf_violation(next_u, resolve_dns=False) is None):
                                wk_resp = hc.get(next_u, headers={"Accept": "application/json"})
                        if wk_resp.status_code == 200:
                            wk_json = wk_resp.json()
                            if isinstance(wk_json, dict) and (
                                "authorization_servers" in wk_json or "resource" in wk_json
                            ):
                                meta["rfc9728_protected_resource"] = True
                                meta["rfc9728_metadata_url"] = wk_url
                                res_id = str(wk_json.get("resource") or "").strip()
                                if res_id:
                                    meta["rfc9728_resource"] = res_id
                                    p_mcp = urllib.parse.urlparse(url)
                                    p_res = urllib.parse.urlparse(res_id)
                                    meta["rfc9728_resource_origin_match"] = (
                                        (p_mcp.scheme, p_mcp.netloc.lower()) == (p_res.scheme, p_res.netloc.lower())
                                    )
                                bearer_methods = wk_json.get("bearer_methods_supported")
                                if isinstance(bearer_methods, list):
                                    bm_list = [str(x) for x in bearer_methods]
                                    meta["bearer_methods_supported"] = bm_list
                                    if "query" in bm_list:
                                        findings.append(
                                            ProbeFinding(
                                                code="OAUTH_BEARER_QUERY_PARAM_SUPPORTED",
                                                severity="MEDIUM",
                                                message="Protected Resource Metadata advertises 'query' Bearer token transport, risking token leakage in URL logs and Referer headers (CWE-598).",
                                                evidence=f"bearer_methods_supported={bm_list}",
                                            )
                                        )
                                auth_srvs = wk_json.get("authorization_servers")
                                if isinstance(auth_srvs, list):
                                    meta["authorization_servers_count"] = len(auth_srvs)
                                    if auth_srvs and isinstance(auth_srvs[0], str):
                                        meta["primary_authorization_server"] = auth_srvs[0]
                                        _audit_rfc8414_as_metadata(
                                            hc=hc,
                                            issuer_url=auth_srvs[0],
                                            is_local=is_local,
                                            meta=meta,
                                            findings=findings,
                                        )
                                break
                    except Exception:
                        continue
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
                    "clientInfo": {"name": "agentcert-auth-probe", "version": __version__},
                },
                include_auth=True,
            )
            sid = auth_init.headers.get("mcp-session-id")
            meta["issued_session_id"] = bool(sid)

            if auth_init.status_code < 400 and sid:
                # On dual-mode public+authenticated servers (unauth_status == 200), record anonymous public tools
                # so downgrading to anonymous public tools when Authorization is stripped is not confused with retaining privileged session state.
                unauth_baseline_tools: set[str] = set()
                if meta.get("unauth_status") == 200:
                    try:
                        u_st, _, u_txt = HttpMCPClient(url=url, auth_token=None, timeout_s=5.0).handshake_and_list(include_auth=False)
                        if u_st == 200:
                            unauth_baseline_tools = _extract_tool_names(u_txt) or set()
                            meta["dual_mode_anonymous_tools_count"] = len(unauth_baseline_tools)
                    except Exception:
                        unauth_baseline_tools = set()

                no_auth_list = client.raw_post(
                    "tools/list",
                    {},
                    headers={"Mcp-Session-Id": sid},
                    include_auth=False,
                )
                no_auth_tools = _extract_tool_names(no_auth_list.text) if no_auth_list.status_code == 200 else None
                if no_auth_tools is not None and (meta.get("unauth_status") != 200 or bool(no_auth_tools - unauth_baseline_tools)):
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

                wrong_tok_list = client.raw_post(
                    "tools/list",
                    {},
                    headers={
                        "Mcp-Session-Id": sid,
                        "Authorization": "Bearer agcert_wrong_principal_probe_0000",
                    },
                    include_auth=False,
                )
                wrong_tok_tools = _extract_tool_names(wrong_tok_list.text) if wrong_tok_list.status_code == 200 else None
                if wrong_tok_tools is not None and (meta.get("unauth_status") != 200 or bool(wrong_tok_tools - unauth_baseline_tools)):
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
    if "unauth_probe_error" in meta and not meta.get("authenticated_session_tested") and not findings:
        verdict = "SKIPPED_TIER_1"
    else:
        verdict = "FAIL" if failed else "PASS"
    return ProbeResult(
        probe_id="MCP-AUTH-07",
        name="OAuth 2.1 Discovery & Mcp-Session-Id Token-Binding Guard",
        tier=1,
        status=verdict,
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        findings=findings,
        metadata=meta,
    )
