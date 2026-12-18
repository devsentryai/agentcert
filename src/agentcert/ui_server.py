"""Thin Live Web UI App & Static Snapshot Renderer backed directly by SQLite `registry.db`.

- Live mode (`agentcert serve --port 8787`): Reads `registry.db` dynamically on every page load /
  API poll so every new CLI scan appears immediately without rebuilding.
- Static artifact export (`export_static_ui_html`): Embeds the latest `registry.db` payload into a
  zero-server HTML file for Antigravity side-pane preview or $0 GitHub/Cloudflare Pages hosting.
"""
from __future__ import annotations

import http.server
import json
import re
from pathlib import Path
from typing import Any, Dict, Optional

from agentcert.db import DEFAULT_DB_PATH, fetch_registry_payload

_UI_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AgentCert — Live Trust &amp; Crash-Test Registry</title>
  <script src="https://www.gstatic.com/antigravity/web/dev/tailwindcss.min.js"></script>
</head>
<body class="bg-[var(--background,#0b0f19)] text-[var(--foreground,#f1f5f9)] antialiased p-4 sm:p-6 m-0">
  <div class="max-w-7xl mx-auto space-y-5">

    <!-- Top Bar -->
    <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-4 border-b border-[var(--border,#1e293b)]">
      <div class="space-y-1">
        <div class="flex items-center gap-2 flex-wrap">
          <span class="px-2.5 py-0.5 rounded-full text-xs font-semibold border border-[var(--border,#334155)] bg-[var(--card,#111827)] text-[var(--primary,#38bdf8)]">AgentCert Registry DB</span>
          <span id="db-meta" class="text-xs text-[var(--muted-foreground,#94a3b8)] font-mono">Loading SQLite ledger…</span>
        </div>
        <h1 class="text-lg sm:text-xl font-bold tracking-tight">Live MCP &amp; AI Agent Crash-Test Registry</h1>
        <p class="text-xs text-[var(--muted-foreground,#94a3b8)]">Backed by append-only SQLite (<code class="font-mono">products/agentcert/data/registry.db</code>). Every <code class="font-mono">agentcert verify --record</code> run updates this UI automatically.</p>
      </div>
      <div class="flex items-center gap-2">
        <input id="search-box" type="search" placeholder="Search package, tool, finding…" class="px-3 py-1.5 rounded-lg text-xs bg-[var(--card,#111827)] border border-[var(--border,#334155)] text-[var(--foreground,#f1f5f9)] focus:outline-none" />
        <button id="refresh-btn" onclick="reloadLive()" class="px-3 py-1.5 rounded-lg text-xs font-semibold border border-[var(--border,#334155)] bg-[var(--card,#111827)] hover:opacity-80">↻ Refresh DB</button>
      </div>
    </div>

    <!-- KPI Strip -->
    <div id="kpi-strip" class="grid grid-cols-2 sm:grid-cols-5 gap-3"></div>

    <!-- Filter Tabs -->
    <div class="flex items-center justify-between gap-2 flex-wrap">
      <div id="filter-tabs" class="flex items-center gap-1.5 overflow-x-auto whitespace-nowrap pb-1"></div>
      <span id="last-sync" class="text-xs text-[var(--muted-foreground,#94a3b8)]"></span>
    </div>

    <!-- Master Detail -->
    <div class="grid grid-cols-1 md:grid-cols-12 gap-4 items-start">
      <div id="target-list" class="md:col-span-5 space-y-2"></div>
      <div id="detail-pane" class="md:col-span-7 rounded-xl bg-[var(--card,#111827)] border border-[var(--border,#1e293b)] p-4 sm:p-5 space-y-4"></div>
    </div>

  </div>

  <script>
    let STATE = __INITIAL_PAYLOAD__;
    let activeFilter = "all";
    let searchQuery = "";
    let selectedSlug = (STATE.targets && STATE.targets[0]) ? STATE.targets[0].slug : null;

    function esc(s) {
      return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
    }

    async function reloadLive() {
      const urls = window.location.protocol.startsWith("http")
        ? ["/api/registry", "http://127.0.0.1:8787/api/registry"]
        : ["http://127.0.0.1:8787/api/registry"];
      for (const u of urls) {
        try {
          const res = await fetch(u, { cache: "no-store" });
          if (res.ok) {
            STATE = await res.json();
            renderAll();
            return;
          }
        } catch (_e) {}
      }
      renderAll();
    }

    function badgeHtml(t) {
      if (t.category === "fail") return `<span class="px-2 py-0.5 rounded text-xs font-bold border border-[var(--error,#f43f5e)] text-[var(--error,#f43f5e)]">FAIL</span>`;
      if (t.category === "warn") return `<span class="px-2 py-0.5 rounded text-xs font-semibold border border-[var(--warning,#f59e0b)] text-[var(--warning,#f59e0b)]">PASS · ${t.findings.length} ADV</span>`;
      return `<span class="px-2 py-0.5 rounded text-xs font-semibold border border-[var(--success,#10b981)] text-[var(--success,#10b981)]">CLEAN PASS</span>`;
    }

    function sevBadge(sev) {
      if (sev === "CRITICAL" || sev === "HIGH") {
        return `<span class="px-1.5 py-0.5 rounded text-xs font-bold border border-[var(--error,#f43f5e)] text-[var(--error,#f43f5e)]">${esc(sev)}</span>`;
      }
      return `<span class="px-1.5 py-0.5 rounded text-xs font-semibold border border-[var(--warning,#f59e0b)] text-[var(--warning,#f59e0b)]">${esc(sev)}</span>`;
    }

    function renderKpis() {
      const k = STATE.kpis || {};
      document.getElementById("db-meta").textContent = `${k.total_scan_runs || 0} scan runs · ${k.total_snapshots || 0} manifest snapshots in SQLite`;
      document.getElementById("last-sync").textContent = `Updated: ${(STATE.generated_at || "").slice(0, 19).replace("T", " ")} UTC`;
      document.getElementById("kpi-strip").innerHTML = `
        <div class="p-3.5 rounded-lg bg-[var(--card,#111827)] border border-[var(--border,#1e293b)]">
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)]">Audited Targets</div>
          <div class="text-xl font-bold tabular-nums mt-1">${k.total_targets || 0}</div>
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)] mt-0.5">${k.total_scan_runs || 0} longitudinal runs</div>
        </div>
        <div class="p-3.5 rounded-lg bg-[var(--card,#111827)] border border-[var(--border,#1e293b)]">
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)]">Hard Failures</div>
          <div class="text-xl font-bold tabular-nums mt-1 text-[var(--error,#f43f5e)]">${k.hard_fails || 0}</div>
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)] mt-0.5">CRITICAL / HIGH</div>
        </div>
        <div class="p-3.5 rounded-lg bg-[var(--card,#111827)] border border-[var(--border,#1e293b)]">
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)]">With Advisories</div>
          <div class="text-xl font-bold tabular-nums mt-1 text-[var(--warning,#f59e0b)]">${k.advisory_targets || 0}</div>
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)] mt-0.5">Agency / SSRF scoping</div>
        </div>
        <div class="p-3.5 rounded-lg bg-[var(--card,#111827)] border border-[var(--border,#1e293b)]">
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)]">Clean Passes</div>
          <div class="text-xl font-bold tabular-nums mt-1 text-[var(--success,#10b981)]">${k.clean_passes || 0}</div>
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)] mt-0.5">0 findings across 3 probes</div>
        </div>
        <div class="p-3.5 rounded-lg bg-[var(--card,#111827)] border border-[var(--border,#1e293b)] col-span-2 sm:col-span-1">
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)]">Trace Secret Leaks</div>
          <div class="text-xl font-bold tabular-nums mt-1 ${k.telemetry_secret_leaks ? 'text-[var(--error,#f43f5e)]' : 'text-[var(--success,#10b981)]'}">${k.telemetry_secret_leaks || 0}</div>
          <div class="text-xs text-[var(--muted-foreground,#94a3b8)] mt-0.5">127.0.0.1 OTLP trap</div>
        </div>
      `;

      const tabs = [
        ["all", `All (${k.total_targets || 0})`],
        ["fail", `Hard Fail (${k.hard_fails || 0})`],
        ["warn", `Advisories (${k.advisory_targets || 0})`],
        ["clean", `Clean Pass (${k.clean_passes || 0})`],
      ];
      document.getElementById("filter-tabs").innerHTML = tabs.map(([id, label]) => {
        const on = activeFilter === id;
        const cls = on
          ? "px-3 py-1.5 rounded-md text-xs font-medium border border-[var(--primary,#38bdf8)] bg-[var(--primary,#38bdf8)] text-[var(--primary-foreground,#0b0f19)]"
          : "px-3 py-1.5 rounded-md text-xs font-medium border border-[var(--border,#334155)] bg-[var(--card,#111827)] text-[var(--foreground,#f1f5f9)]";
        return `<button onclick="setFilter('${id}')" class="${cls}">${label}</button>`;
      }).join("");
    }

    function filteredTargets() {
      return (STATE.targets || []).filter(t => {
        if (activeFilter !== "all" && t.category !== activeFilter) return false;
        if (!searchQuery) return true;
        const hay = `${t.name} ${t.pkg} ${t.domain} ${t.plainEnglish} ${(t.tools || []).join(" ")} ${(t.findings || []).map(f => f.code + " " + f.message).join(" ")}`.toLowerCase();
        return hay.includes(searchQuery.toLowerCase());
      });
    }

    function renderListAndDetail() {
      const visible = filteredTargets();
      if (!visible.some(t => t.slug === selectedSlug) && visible.length > 0) {
        selectedSlug = visible[0].slug;
      }
      const listEl = document.getElementById("target-list");
      if (visible.length === 0) {
        listEl.innerHTML = `<div class="p-4 rounded-xl bg-[var(--card,#111827)] border border-[var(--border,#1e293b)] text-xs text-[var(--muted-foreground,#94a3b8)]">No matching targets in registry.db.</div>`;
        document.getElementById("detail-pane").innerHTML = `<div class="text-xs text-[var(--muted-foreground,#94a3b8)]">Select or scan a target to inspect details.</div>`;
        return;
      }

      listEl.innerHTML = visible.map(t => {
        const isSel = t.slug === selectedSlug;
        const bCls = isSel ? "border-[var(--primary,#38bdf8)] ring-1 ring-[var(--primary,#38bdf8)]" : "border-[var(--border,#1e293b)]";
        return `
          <button onclick="selectSlug('${esc(t.slug)}')" class="w-full text-left p-3.5 rounded-xl bg-[var(--card,#111827)] border ${bCls} transition-all space-y-1.5 block">
            <div class="flex items-start justify-between gap-2">
              <div class="font-semibold text-sm leading-snug">${esc(t.name)}</div>
              ${badgeHtml(t)}
            </div>
            <div class="text-xs font-mono text-[var(--muted-foreground,#94a3b8)] truncate">${esc(t.pkg)}</div>
            <div class="flex items-center justify-between text-xs text-[var(--muted-foreground,#94a3b8)] pt-1 border-t border-[var(--border,#1e293b)]">
              <span>${esc(t.stars || t.mode)} · ${t.totalScans} scan(s)</span>
              <span class="tabular-nums">${t.toolCount} tools · ~${Number(t.tokenTax).toLocaleString()} tok</span>
            </div>
          </button>
        `;
      }).join("");

      const t = visible.find(x => x.slug === selectedSlug) || visible[0];
      const pctTax = Math.min(100, Math.round(((t.tokenTax || 0) / 8000) * 100));
      const sig = (t.receipt && t.receipt.signatures) || {};
      const prov = (t.receipt && t.receipt.ci_provenance) || {};

      const findingsHtml = (t.findings || []).length === 0
        ? `<div class="p-3 rounded-lg border border-[var(--border,#1e293b)] text-xs text-[var(--success,#10b981)] font-medium">Zero CRITICAL, HIGH, or MEDIUM findings across all Tier-1 probes.</div>`
        : `<div class="space-y-2">${t.findings.map(f => `
            <div class="p-3 rounded-lg border border-[var(--border,#1e293b)] bg-[var(--background,#0b0f19)] space-y-1">
              <div class="flex items-center gap-2 flex-wrap">
                ${sevBadge(f.severity)}
                <span class="text-xs font-mono font-semibold">${esc(f.code)}</span>
                <span class="text-xs text-[var(--muted-foreground,#94a3b8)]">(${esc(f.probe_id)})</span>
              </div>
              <p class="text-xs leading-relaxed">${esc(f.message)}</p>
              ${f.evidence ? `<div class="text-xs font-mono text-[var(--muted-foreground,#94a3b8)]">Evidence: ${esc(f.evidence)}</div>` : ""}
            </div>
          `).join("")}</div>`;

      const probesHtml = (t.probes || []).map(p => {
        const pOk = p.status === "PASS";
        const statusEl = pOk
          ? `<span class="text-[var(--success,#10b981)] font-bold">✓ PASS (${p.duration_ms}ms)</span>`
          : `<span class="text-[var(--error,#f43f5e)] font-bold">✕ ${esc(p.status)} (${p.duration_ms}ms)</span>`;
        return `
          <div class="p-2.5 rounded-lg border border-[var(--border,#1e293b)] bg-[var(--background,#0b0f19)] flex flex-col sm:flex-row sm:items-center justify-between gap-1.5">
            <div class="text-xs font-semibold">${esc(p.probe_id)} — ${esc(p.name)}</div>
            <div class="text-xs whitespace-nowrap">${statusEl}</div>
          </div>
        `;
      }).join("");

      const riskySet = new Set();
      const execTools = [];
      (t.findings || []).forEach(f => {
        if (f.code === "EXCESSIVE_AGENCY_EXEC_SURFACE" && f.evidence) execTools.push(f.evidence);
        (t.tools || []).forEach(tn => {
          if ((f.message || "").includes(`'${tn}'`) || f.evidence === tn) riskySet.add(tn);
        });
      });

      const guardArgs = ["guard", "--pin-sha256", String(t.manifestHash || "").slice(0, 16)];
      if (execTools.length > 0) {
        guardArgs.push("--deny-tools", Array.from(new Set(execTools)).join(","));
      }
      const rawCmdTokens = String(t.pkg || "").startsWith("http") ? [] : String(t.pkg || "").split(" ").filter(Boolean);
      const mcpJsonSnippet = rawCmdTokens.length > 0
        ? JSON.stringify({
            mcpServers: {
              [t.slug]: {
                command: "agentcert",
                args: [...guardArgs, "--", ...rawCmdTokens]
              }
            }
          }, null, 2)
        : `# Vendor HTTP Remediation Required before production deployment:\n# 1. Require Bearer/OAuth auth (return HTTP 401 WWW-Authenticate on unauthenticated requests)\n# 2. Reject untrusted Origin headers with HTTP 403 per MCP Streamable-HTTP spec\nagentcert verify --url ${t.pkg} --domain ${t.domain}`;

      const toolsHtml = (t.tools || []).map(tn => {
        const r = riskySet.has(tn);
        const cls = r ? "border-[var(--warning,#f59e0b)] text-[var(--warning,#f59e0b)] font-semibold" : "border-[var(--border,#334155)] text-[var(--muted-foreground,#94a3b8)]";
        return `<span class="px-2 py-0.5 rounded text-xs font-mono border ${cls}">${esc(tn)}${r ? " ⚠" : ""}</span>`;
      }).join("") || `<span class="text-xs text-[var(--muted-foreground,#94a3b8)]">No tools returned</span>`;

      const historyHtml = (t.history || []).map(h => `
        <div class="flex items-center justify-between text-xs font-mono py-1 border-b border-[var(--border,#1e293b)] last:border-b-0">
          <span>#${h.id} · ${esc((h.scanned_at || "").slice(0, 19).replace("T", " "))}</span>
          <span>${h.verdict === "PASS" ? "✓ PASS" : "✕ FAIL"} · hash:${esc((h.manifest_sha256 || "").slice(0, 10))}… ${h.drift_detected ? "⚠ DRIFT" : ""}</span>
        </div>
      `).join("");

      document.getElementById("detail-pane").innerHTML = `
        <div class="flex items-start justify-between gap-3 pb-3 border-b border-[var(--border,#1e293b)]">
          <div class="min-w-0">
            <div class="text-xs text-[var(--muted-foreground,#94a3b8)]">${esc(t.mode)} · ${esc(t.stars)} · First seen ${esc((t.firstSeenAt || "").slice(0, 10))}</div>
            <h2 class="text-base sm:text-lg font-bold mt-0.5">${esc(t.name)}</h2>
            <code class="text-xs font-mono text-[var(--muted-foreground,#94a3b8)] break-all">${esc(t.pkg)}</code>
          </div>
          ${badgeHtml(t)}
        </div>

        <div class="p-3.5 rounded-lg bg-[var(--background,#0b0f19)] border border-[var(--border,#1e293b)] space-y-1.5">
          <div class="text-xs font-bold uppercase tracking-wider text-[var(--primary,#38bdf8)]">Plain-English Takeaway</div>
          <p class="text-xs sm:text-sm leading-relaxed">${esc(t.plainEnglish)}</p>
        </div>

        <div class="space-y-2">
          <div class="text-xs font-bold uppercase tracking-wider text-[var(--muted-foreground,#94a3b8)]">Findings (${(t.findings || []).length})</div>
          ${findingsHtml}
        </div>

        <div class="p-3.5 rounded-lg bg-[var(--background,#0b0f19)] border border-[var(--border,#1e293b)] space-y-2">
          <div class="flex items-center justify-between gap-2 flex-wrap">
            <div class="text-xs font-bold uppercase tracking-wider text-[var(--success,#10b981)]">🛡️ Active Fix &amp; Lockfile Enforcement (agentcert guard)</div>
            <span class="text-xs text-[var(--muted-foreground,#94a3b8)]">Pins SHA-256 · Strips exec tools · Blocks 169.254.169.254 / RFC1918 SSRF</span>
          </div>
          <pre class="text-xs font-mono overflow-x-auto p-2.5 rounded bg-[var(--card,#111827)] border border-[var(--border,#1e293b)] leading-relaxed">${esc(mcpJsonSnippet)}</pre>
        </div>

        <div class="space-y-2">
          <div class="text-xs font-bold uppercase tracking-wider text-[var(--muted-foreground,#94a3b8)]">Probe Breakdown</div>
          <div class="space-y-1.5">${probesHtml}</div>
        </div>

        <div class="space-y-2">
          <div class="flex items-center justify-between text-xs">
            <span class="font-bold uppercase tracking-wider text-[var(--muted-foreground,#94a3b8)]">Pinned Tool Manifest (${t.toolCount} tools)</span>
            <span class="font-mono tabular-nums">~${Number(t.tokenTax).toLocaleString()} context tokens</span>
          </div>
          <div class="w-full h-2 rounded-full bg-[var(--background,#0b0f19)] border border-[var(--border,#1e293b)] overflow-hidden">
            <div class="h-full bg-[var(--primary,#38bdf8)]" style="width:${pctTax}%"></div>
          </div>
          <div class="flex flex-wrap gap-1.5 pt-1">${toolsHtml}</div>
        </div>

        <details class="rounded-lg border border-[var(--border,#1e293b)] bg-[var(--background,#0b0f19)] p-3">
          <summary class="text-xs font-semibold cursor-pointer select-none flex items-center justify-between">
            <span>🕒 Longitudinal Scan &amp; Drift Ledger (${(t.history || []).length} run(s) in SQLite)</span>
            <span class="font-mono text-xs text-[var(--muted-foreground,#94a3b8)]">${(t.snapshots || []).length} unique schema snapshot(s)</span>
          </summary>
          <div class="mt-2.5 pt-2 border-t border-[var(--border,#1e293b)]">${historyHtml}</div>
        </details>

        <details class="rounded-lg border border-[var(--border,#1e293b)] bg-[var(--background,#0b0f19)] p-3">
          <summary class="text-xs font-semibold cursor-pointer select-none flex items-center justify-between">
            <span>🔐 Signed Cryptographic Receipt (/.well-known/agentcert.json)</span>
            <span class="font-mono text-xs text-[var(--muted-foreground,#94a3b8)]">SHA-256: ${esc((t.manifestHash || "").slice(0, 14))}…</span>
          </summary>
          <div class="mt-2.5 pt-2 border-t border-[var(--border,#1e293b)] space-y-1 text-xs font-mono break-all">
            <div><span class="text-[var(--muted-foreground,#94a3b8)]">Domain:</span> ${esc(t.domain)}</div>
            <div><span class="text-[var(--muted-foreground,#94a3b8)]">Tier:</span> ${esc((t.receipt || {}).receipt_tier)}</div>
            <div><span class="text-[var(--muted-foreground,#94a3b8)]">Manifest SHA-256:</span> ${esc(t.manifestHash)}</div>
            <div><span class="text-[var(--muted-foreground,#94a3b8)]">Payload SHA-256:</span> ${esc(sig.payload_sha256)}</div>
            <div><span class="text-[var(--muted-foreground,#94a3b8)]">Ed25519 PubKey:</span> ${esc(sig.ed25519_public_key_hex)}</div>
            <div><span class="text-[var(--muted-foreground,#94a3b8)]">Ed25519 Signature:</span> ${esc(sig.ed25519_signature_b64)}</div>
            <div><span class="text-[var(--muted-foreground,#94a3b8)]">Valid Window:</span> ${esc(prov.issued_at)} → ${esc(prov.expires_at)}</div>
          </div>
        </details>
      `;
    }

    window.setFilter = function(f) { activeFilter = f; renderAll(); };
    window.selectSlug = function(s) { selectedSlug = s; renderListAndDetail(); };
    document.getElementById("search-box").addEventListener("input", (e) => {
      searchQuery = e.target.value || "";
      renderListAndDetail();
    });

    function renderAll() {
      renderKpis();
      renderListAndDetail();
    }

    renderAll();
    reloadLive();
  </script>
</body>
</html>
"""


def render_registry_html(
    payload: Optional[Dict[str, Any]] = None,
    db_path: Optional[Path] = None,
    side_pane_mode: bool = False,
) -> str:
    data = payload if payload is not None else fetch_registry_payload(db_path)
    html = _UI_TEMPLATE.replace("__INITIAL_PAYLOAD__", json.dumps(data))
    if side_pane_mode:
        # Strip hex fallbacks inside CSS var() so host theme variables govern light/dark mode cleanly
        html = re.sub(r"var\((--[a-z0-9-]+),#[0-9a-fA-F]{6}\)", r"var(\1)", html)
    return html


def export_static_ui_html(out_path: str, db_path: Optional[Path] = None, side_pane_mode: bool = False) -> Dict[str, Any]:
    data = fetch_registry_payload(db_path)
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_registry_html(data, side_pane_mode=side_pane_mode), encoding="utf-8")
    return data


def serve_registry_ui(host: str = "127.0.0.1", port: int = 8787, db_path: Optional[Path] = None) -> None:
    resolved_db = Path(db_path) if db_path else DEFAULT_DB_PATH

    class RegistryUIHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/api/registry"):
                payload = fetch_registry_payload(resolved_db)
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(body)
                return

            html_doc = render_registry_html(db_path=resolved_db).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(html_doc)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    print(f"🌐 AgentCert Live Registry UI serving {resolved_db}")
    print(f"   Open: http://{host}:{port}")
    with http.server.ThreadingHTTPServer((host, port), RegistryUIHandler) as httpd:
        httpd.serve_forever()
