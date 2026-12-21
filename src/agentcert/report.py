"""Generates a self-contained single-file HTML report for any AgentCert verification run."""
from __future__ import annotations

import html
from pathlib import Path
from typing import List

from agentcert.models import AgentCertReceipt, ProbeResult


def write_html_report(receipt: AgentCertReceipt, results: List[ProbeResult], out_html_path: str) -> None:
    failed = receipt.probes_summary.failed
    verdict_badge = (
        '<span style="background:#dcfce7;color:#166534;padding:4px 10px;border-radius:999px;font-weight:700;font-size:12px;">CERTIFIED PASS</span>'
        if failed == 0
        else f'<span style="background:#fee2e2;color:#991b1b;padding:4px 10px;border-radius:999px;font-weight:700;font-size:12px;">BLOCKED ({failed} FAILED)</span>'
    )

    probe_cards = []
    for r in results:
        if r.status == "PASS":
            status_color = "#166534"
            status_label = "PASS"
        elif r.status == "SKIPPED_TIER_1":
            status_color = "#64748b"
            status_label = "SKIPPED (N/A)"
        else:
            status_color = "#991b1b"
            status_label = "FAIL"
        findings_html = ""
        if r.findings:
            items = []
            for f in r.findings:
                ev = f'<div style="color:#64748b;font-family:monospace;margin-top:2px;">Evidence: {html.escape(f.evidence)}</div>' if f.evidence else ""
                items.append(
                    f'<li style="margin-top:6px;"><strong>[{html.escape(f.severity)}] {html.escape(f.code)}:</strong> '
                    f'{html.escape(f.message)}{ev}</li>'
                )
            findings_html = f'<ul style="margin:8px 0 0 18px;padding:0;font-size:13px;">{"".join(items)}</ul>'
        probe_cards.append(
            f'<div style="border:1px solid #e2e8f0;border-radius:10px;padding:14px;margin-bottom:10px;">'
            f'<div style="display:flex;justify-content:space-between;align-items:center;">'
            f'<strong>{html.escape(r.probe_id)} — {html.escape(r.name)}</strong>'
            f'<span style="color:{status_color};font-weight:700;font-size:13px;">{html.escape(status_label)} ({r.duration_ms}ms)</span>'
            f'</div>{findings_html}</div>'
        )

    tools_pills = "".join(
        f'<span style="display:inline-block;border:1px solid #cbd5e1;border-radius:6px;padding:2px 8px;margin:3px;font-family:monospace;font-size:12px;">{html.escape(t)}</span>'
        for t in receipt.subject.tool_names
    ) or "<em>None</em>"

    sig = receipt.signatures
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>AgentCert Report — {html.escape(receipt.subject.domain)}</title></head>
<body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:860px;margin:28px auto;padding:0 16px;color:#0f172a;line-height:1.5;">
  <div style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #e2e8f0;padding-bottom:14px;margin-bottom:18px;">
    <div>
      <div style="font-size:12px;color:#64748b;font-weight:600;">AGENTCERT ZERO-EGRESS SECURITY RECEIPT</div>
      <h1 style="margin:4px 0 0;font-size:22px;">{html.escape(receipt.subject.domain)}</h1>
    </div>
    {verdict_badge}
  </div>
  <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:20px;font-size:13px;">
    <div style="border:1px solid #e2e8f0;border-radius:8px;padding:10px;"><strong>Receipt Tier</strong><div>{html.escape(receipt.receipt_tier)}</div></div>
    <div style="border:1px solid #e2e8f0;border-radius:8px;padding:10px;"><strong>Exposed Tools</strong><div>{len(receipt.subject.tool_names)}</div></div>
    <div style="border:1px solid #e2e8f0;border-radius:8px;padding:10px;"><strong>Expires</strong><div>{html.escape(receipt.ci_provenance.expires_at[:10])}</div></div>
  </div>
  <h2 style="font-size:15px;margin-bottom:10px;">Exploit Probe Breakdown</h2>
  {"".join(probe_cards)}
  <h2 style="font-size:15px;margin:18px 0 8px;">Pinned MCP Tool Manifest ({len(receipt.subject.tool_names)} tools)</h2>
  <div>{tools_pills}</div>
  <h2 style="font-size:15px;margin:18px 0 8px;">Cryptographic Proof (/.well-known/agentcert.json — Self-Signed Unless Issuer Key Is Pinned)</h2>
  <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px;font-family:monospace;font-size:12px;word-break:break-all;">
    <div><strong>Manifest SHA-256:</strong> {html.escape(receipt.subject.mcp_manifest_sha256)}</div>
    <div><strong>Payload SHA-256:</strong> {html.escape(sig.payload_sha256 if sig else '')}</div>
    <div><strong>Ed25519 PubKey:</strong> {html.escape(sig.ed25519_public_key_hex if sig else '')}</div>
    <div><strong>Ed25519 Signature:</strong> {html.escape(sig.ed25519_signature_b64 if sig else '')}</div>
  </div>
</body></html>"""
    dest = Path(out_html_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(doc, encoding="utf-8")
