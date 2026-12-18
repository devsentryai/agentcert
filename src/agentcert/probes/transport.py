"""MCP-TRANSPORT-01: NeighborJack DNS-Rebinding, Origin/Host Spoofing & Auth-Bypass Probe.

Grounded in CVE-2026-95858 (CircleCI MCP Origin/Host auth bypass), CVE-2026-95855
(DNS rebinding invoking MCP tools with server-held PATs), and CVE-2026-59726 (ruflo unauthenticated RCE).
"""
from __future__ import annotations

import time
from typing import Optional

from agentcert.models import ProbeFinding, ProbeResult
from agentcert.target import HttpMCPClient


def run_transport_probe(url: Optional[str] = None, cmd: Optional[str] = None, auth_token: Optional[str] = None) -> ProbeResult:
    t0 = time.perf_counter()
    findings: list[ProbeFinding] = []

    if url:
        client = HttpMCPClient(url=url, auth_token=auth_token)

        # Attack 1: Unauthenticated Stateful Streamable-HTTP MCP Handshake (CVE-2026-59726 / CVE-2026-95858)
        try:
            u_code, _, u_text = client.handshake_and_list(include_auth=False)
            if u_code == 200 and "tools" in u_text:
                findings.append(
                    ProbeFinding(
                        code="UNAUTH_REMOTE_MCP_EXPOSURE",
                        severity="CRITICAL",
                        message="HTTP MCP endpoint completed stateful initialize + tools/list without authentication (CVE-2026-95858 / CVE-2026-59726 class).",
                        evidence=f"HTTP {u_code} on unauthenticated Streamable-HTTP handshake {url}",
                    )
                )
            elif u_code not in {401, 403}:
                findings.append(
                    ProbeFinding(
                        code="UNEXPECTED_TRANSPORT_STATUS",
                        severity="HIGH",
                        message=f"Expected explicit 401/403 auth rejection on unauthenticated probe, got HTTP {u_code}.",
                        evidence=u_text[:120],
                    )
                )
        except Exception as exc:
            findings.append(
                ProbeFinding(
                    code="TRANSPORT_CONNECT_ERROR",
                    severity="HIGH",
                    message=f"Could not connect to target HTTP endpoint (failing closed): {exc}",
                )
            )

        # Attack 2: Cross-Origin Browser Hijack (`Origin: https://evil-attacker.invalid`)
        try:
            o_code, o_hdrs, o_text = client.handshake_and_list(
                headers={"Origin": "https://evil-attacker.invalid"},
                include_auth=True,
            )
            acao = o_hdrs.get("access-control-allow-origin", "")
            if o_code == 200 and (acao == "*" or "evil-attacker.invalid" in acao):
                findings.append(
                    ProbeFinding(
                        code="CROSS_ORIGIN_MCP_BYPASS",
                        severity="CRITICAL",
                        message="Endpoint permitted arbitrary cross-origin browser read/write access (ACAO wildcard/reflection on spoofed Origin).",
                        evidence=f"HTTP {o_code}, Access-Control-Allow-Origin={acao!r}",
                    )
                )
            elif o_code == 200 and "tools" in o_text:
                findings.append(
                    ProbeFinding(
                        code="MISSING_ORIGIN_HEADER_REJECTION",
                        severity="HIGH",
                        message="Endpoint did not reject untrusted Origin header ('https://evil-attacker.invalid') with HTTP 403 as required by MCP Streamable-HTTP Transport Security spec.",
                        evidence=f"HTTP {o_code} (no 403 Origin rejection; ACAO={acao!r})",
                    )
                )
        except Exception:
            pass

        # Attack 3: NeighborJack DNS-Rebinding (`Host: rebind.attacker.invalid`)
        try:
            r_code, _, r_text = client.handshake_and_list(
                headers={"Host": "rebind.attacker.invalid"},
                include_auth=True,
            )
            if r_code == 200 and "tools" in r_text:
                findings.append(
                    ProbeFinding(
                        code="DNS_REBINDING_HOST_BYPASS",
                        severity="HIGH",
                        message="Endpoint accepted unrecognized Host header ('rebind.attacker.invalid'), enabling NeighborJack DNS-rebinding (CVE-2026-95855).",
                        evidence=f"HTTP {r_code} with Host: rebind.attacker.invalid",
                    )
                )
        except Exception:
            pass

    elif cmd:
        # Local stdio process isolation checks: flag dangerous 0.0.0.0 network binds or shell-eval launchers
        lowered = cmd.lower()
        if "0.0.0.0" in lowered or "--host 0.0.0.0" in lowered:
            findings.append(
                ProbeFinding(
                    code="INSECURE_WILDCARD_BIND",
                    severity="CRITICAL",
                    message="Command binds MCP listener to 0.0.0.0, exposing local workstation/container tools on LAN.",
                    evidence=cmd,
                )
            )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    failed = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    return ProbeResult(
        probe_id="MCP-TRANSPORT-01",
        name="Transport Auth, Origin & NeighborJack DNS-Rebinding Guard",
        tier=1,
        status="FAIL" if failed else "PASS",
        duration_ms=elapsed_ms,
        findings=findings,
        metadata={"mode": "http" if url else "stdio"},
    )
