"""Enterprise Trust & Crash-Test Console (`agentcert serve` & static `/agentcert/` export).

Precision 1px hairline-grid security interface in DevSentry's Crisp Light + Enterprise Royal Blue
design system, backed directly by SQLite `registry.db`:
- Pure self-contained CSS (zero external JS/Tailwind CDN dependency — works 100% air-gapped).
- Bespoke DevSentry Isometric Bastion & AgentCert Cryptographic Merkle-Seal vector marks.
- 5-cell telemetry strip, T1/M2/S3 probe matrix cells, HTTP/STDIO transport badges, 7-section
  deep engineering inspector, longitudinal drift ledger, and one-click `agentcert guard` policy copy.
"""
from __future__ import annotations

import http.server
import json
from pathlib import Path
from typing import Any, Dict, Optional

from agentcert.db import DEFAULT_DB_PATH, fetch_registry_payload

# Bespoke geometric vector marks (shared brand architecture)
DEVSENTRY_LOGO_SVG = """<svg width="32" height="32" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-label="DevSentry mark">
  <rect width="36" height="36" rx="9" fill="#2563EB"/>
  <path d="M8.5 11.8L18 6.3L27.5 11.8L23.9 13.9L18 10.5L12.1 13.9V22.1L18 25.5V29.7L8.5 24.2V11.8Z" fill="#FFFFFF"/>
  <path d="M27.5 15V24.2L20.1 28.5V24.4L23.9 22.1V17.1L18 20.5L14.5 18.5L23.9 13L27.5 15Z" fill="#93C5FD"/>
  <path d="M18 13.3L21.2 15.1L18 16.9L14.8 15.1L18 13.3Z" fill="#FFFFFF"/>
</svg>"""

AGENTCERT_LOGO_SVG = """<svg width="32" height="32" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-label="AgentCert mark">
  <rect width="36" height="36" rx="9" fill="#0F172A"/>
  <path d="M13.2 6.5H22.8L29.5 13.2V22.8L22.8 29.5H13.2L6.5 22.8V13.2L13.2 6.5Z" stroke="#60A5FA" stroke-width="2"/>
  <path d="M18 6.5V9.3M29.5 18H26.7M18 29.5V26.7M6.5 18H9.3" stroke="#60A5FA" stroke-width="1.8" stroke-linecap="square"/>
  <path d="M18 11.5L23.4 16.9L19.9 20.4V25H16.1V20.4L12.6 16.9L18 11.5Z" fill="#FFFFFF"/>
  <circle cx="18" cy="16.8" r="2" fill="#2563EB"/>
</svg>"""

_UI_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AgentCert Registry — DevSentry AI Agent Security Console</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 36 36' fill='none'%3E%3Cpath d='M12.2 3H23.8L33 12.2V23.8L23.8 33H12.2L3 23.8V12.2L12.2 3Z' fill='%23EFF6FF' stroke='%232563EB' stroke-width='2.6'/%3E%3Cpath d='M18 9.2L24.8 16L20.3 20.5V26.8H15.7V20.5L11.2 16L18 9.2Z' fill='%230F172A'/%3E%3Ccircle cx='18' cy='15.8' r='2.3' fill='%2310B981'/%3E%3C/svg%3E" />
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    html { scroll-behavior: smooth; background: #f1f5f9; color: #0f172a; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
      font-feature-settings: "cv02", "cv03", "cv04", "cv11";
      background: #f1f5f9;
      color: #0f172a;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    a { color: inherit; text-decoration: none; }
    code, pre, .mono {
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
      font-variant-numeric: tabular-nums;
    }
    .scroll-thin::-webkit-scrollbar { width: 6px; height: 6px; }
    .scroll-thin::-webkit-scrollbar-track { background: #f8fafc; }
    .scroll-thin::-webkit-scrollbar-thumb { background: #cbd5e1; border-radius: 3px; }

    /* Unified Sticky Top Menu (Pixel-identical across /, /platform/, and /agentcert/) */
    .topbar {
      position: sticky;
      top: 0;
      z-index: 40;
      background: rgba(255, 255, 255, 0.96);
      backdrop-filter: blur(10px);
      border-bottom: 1px solid #e2e8f0;
    }
    .topbar-inner {
      max-width: 1240px;
      margin: 0 auto;
      padding: 0 28px;
      height: 64px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }
    .brand-lockup { display: flex; align-items: center; gap: 10px; }
    .brand-link { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; letter-spacing: -0.02em; color: #0f172a; }
    .brand-sep { color: #cbd5e1; font-size: 15px; }
    .sub-lockup { display: flex; align-items: center; gap: 7px; }
    .sub-name { font-size: 12px; font-weight: 700; letter-spacing: 0.04em; color: #2563eb; }
    .db-meta {
      font-size: 11px;
      color: #64748b;
      padding-left: 10px;
      margin-left: 4px;
      border-left: 1px solid #e2e8f0;
    }

    .nav-right { display: flex; align-items: center; gap: 24px; font-size: 14px; font-weight: 500; color: #475569; }
    .nav-right a:hover { color: #0f172a; }
    .nav-right a.active { color: #2563eb; font-weight: 600; }
    .mobile-cta { display: none; }
    .mobile-back-list { display: none; }
    .btn-blue {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 9px 16px;
      border-radius: 8px;
      background: #2563eb;
      color: #ffffff !important;
      font-size: 13.5px;
      font-weight: 600;
      border: 1px solid #2563eb;
      cursor: pointer;
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.08);
      white-space: nowrap;
    }
    .btn-blue:hover { background: #1d4ed8; border-color: #1d4ed8; }

    /* Main 1px Architectural Rail Container */
    .rail {
      max-width: 1240px;
      margin: 0 auto;
      background: #ffffff;
      border-left: 1px solid #cbd5e1;
      border-right: 1px solid #cbd5e1;
      min-height: calc(100vh - 64px);
    }

    /* 5-Cell Telemetry Strip */
    .kpi-strip {
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      border-bottom: 1px solid #cbd5e1;
      background: #f8fafc;
    }
    .kpi-cell {
      padding: 15px 20px;
      border-right: 1px solid #e2e8f0;
    }
    .kpi-cell:last-child { border-right: none; }
    .kpi-idx { font-size: 10px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: #64748b; }
    .kpi-val { font-size: 25px; font-weight: 700; margin-top: 4px; letter-spacing: -0.02em; }
    .kpi-sub { font-size: 11px; color: #64748b; margin-top: 2px; }
    .c-navy { color: #0f172a; }
    .c-blue { color: #2563eb; }
    .c-red { color: #dc2626; }
    .c-amber { color: #d97706; }
    .c-green { color: #059669; }

    /* Filter & Search Control Rail */
    .control-rail {
      padding: 10px 20px;
      border-bottom: 1px solid #cbd5e1;
      background: #ffffff;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .filter-tabs { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .ftab {
      padding: 5px 11px;
      border-radius: 3px;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.03em;
      background: #f8fafc;
      color: #475569;
      border: 1px solid #cbd5e1;
      cursor: pointer;
    }
    .ftab:hover { color: #0f172a; border-color: #94a3b8; }
    .ftab.active { background: #2563eb; color: #ffffff; border-color: #1d4ed8; }

    .search-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .legend { font-size: 10.5px; color: #64748b; letter-spacing: 0.03em; }
    .search-box {
      width: 260px;
      padding: 5px 10px;
      border-radius: 3px;
      font-size: 12px;
      background: #f8fafc;
      border: 1px solid #cbd5e1;
      color: #0f172a;
      outline: none;
    }
    .search-box:focus { background: #ffffff; border-color: #2563eb; box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.12); }

    /* Master-Detail Split Console */
    .console-split {
      display: grid;
      grid-template-columns: minmax(360px, 40%) minmax(0, 1fr);
      align-items: stretch;
    }
    .ledger-list {
      border-right: 1px solid #cbd5e1;
      max-height: calc(100vh - 175px);
      overflow-y: auto;
      overflow-x: hidden;
      background: #ffffff;
      min-width: 0;
    }
    .pkg-row {
      width: 100%;
      max-width: 100%;
      text-align: left;
      background: #ffffff;
      border: none;
      border-bottom: 1px solid #e2e8f0;
      border-left: 3px solid transparent;
      padding: 13px 16px;
      cursor: pointer;
      display: block;
      font-family: inherit;
      overflow: hidden;
      transition: background 0.1s ease;
    }
    .pkg-row:hover { background: #f8fafc; }
    .pkg-row.selected {
      background: #eff6ff;
      border-left-color: #2563eb;
    }
    .row-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; min-width: 0; }
    .row-title {
      flex: 1;
      min-width: 0;
      font-size: 13px;
      font-weight: 600;
      color: #0f172a;
      line-height: 1.38;
      overflow-wrap: break-word;
      word-break: break-word;
    }
    .row-cmd {
      display: block;
      max-width: 100%;
      font-size: 11px;
      color: #64748b;
      margin-top: 4px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .row-foot {
      margin-top: 9px;
      padding-top: 7px;
      border-top: 1px solid #f1f5f9;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px 10px;
      flex-wrap: wrap;
    }
    .pkg-row.selected .row-foot { border-top-color: #dbeafe; }

    /* Architectural Status Chips & T1/M2/S3 Probe Matrix */
    .st-chip {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 7px;
      border-radius: 2px;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      white-space: nowrap;
      flex-shrink: 0;
    }
    .st-dot { width: 5px; height: 5px; display: inline-block; }
    .st-fail { background: #fef2f2; color: #dc2626; border: 1px solid #fca5a5; }
    .st-fail .st-dot { background: #dc2626; }
    .st-warn { background: #fffbeb; color: #b45309; border: 1px solid #fcd34d; }
    .st-warn .st-dot { background: #d97706; }
    .st-ok { background: #ecfdf5; color: #047857; border: 1px solid #6ee7b7; }
    .st-ok .st-dot { background: #059669; }
    .st-oauth { background: #eff6ff; color: #1d4ed8; border: 1px solid #93c5fd; }
    .st-oauth .st-dot { background: #2563eb; }

    .mode-tag {
      font-size: 9.5px;
      font-weight: 600;
      padding: 1px 5px;
      border: 1px solid #cbd5e1;
      background: #f8fafc;
      color: #334155;
    }
    .pmatrix {
      display: inline-flex;
      border: 1px solid #cbd5e1;
      background: #ffffff;
      font-size: 9.5px;
      font-weight: 600;
    }
    .pcell { padding: 1px 5px; border-right: 1px solid #cbd5e1; }
    .pcell:last-child { border-right: none; }
    .p-ok { color: #047857; }
    .p-skip { color: #64748b; background: #f8fafc; }
    .p-err { color: #dc2626; background: #fef2f2; font-weight: 700; }

    /* Right Deep Inspector */
    .inspector {
      padding: 22px 26px;
      background: #ffffff;
      display: flex;
      flex-direction: column;
      gap: 20px;
      min-width: 0;
      overflow-x: hidden;
      scroll-margin-top: 102px;
    }
    .inspector > * { min-width: 0; max-width: 100%; }
    .insp-head {
      padding-bottom: 16px;
      border-bottom: 1px solid #e2e8f0;
    }
    .insp-meta { font-size: 10.5px; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; color: #64748b; }
    .insp-title { font-size: 20px; font-weight: 700; letter-spacing: -0.02em; color: #0f172a; margin-top: 3px; overflow-wrap: break-word; }
    .cmd-strip {
      margin-top: 10px;
      padding: 7px 11px;
      background: #f8fafc;
      border: 1px solid #cbd5e1;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      min-width: 0;
    }
    .cmd-strip code { flex: 1; min-width: 0; font-size: 11.5px; color: #1e293b; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .mini-btn {
      padding: 3px 8px;
      font-size: 10px;
      font-weight: 600;
      background: #ffffff;
      color: #1d4ed8;
      border: 1px solid #93c5fd;
      border-radius: 2px;
      cursor: pointer;
      flex-shrink: 0;
    }
    .mini-btn:hover { background: #eff6ff; border-color: #2563eb; }

    .sec-tag {
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: #1d4ed8;
      margin-bottom: 7px;
    }
    .summary-p { font-size: 13.5px; color: #1e293b; line-height: 1.6; }

    .findings-box { border: 1px solid #cbd5e1; }
    .finding-item {
      padding: 12px 14px;
      background: #f8fafc;
      border-bottom: 1px solid #e2e8f0;
    }
    .finding-item:last-child { border-bottom: none; }
    .finding-hdr { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
    .sev-badge { padding: 1px 6px; font-size: 10px; font-weight: 700; border-radius: 2px; }
    .sev-crit { background: #fef2f2; color: #dc2626; border: 1px solid #fca5a5; }
    .sev-med { background: #fffbeb; color: #b45309; border: 1px solid #fcd34d; }
    .finding-body { font-size: 12.5px; color: #334155; margin-top: 5px; line-height: 1.55; }
    .finding-ev {
      font-size: 11px;
      color: #64748b;
      margin-top: 6px;
      padding-top: 5px;
      border-top: 1px dashed #cbd5e1;
      word-break: break-all;
    }
    .zero-box {
      padding: 11px 14px;
      border: 1px solid #6ee7b7;
      background: #ecfdf5;
      color: #065f46;
      font-size: 12px;
      font-weight: 600;
    }

    /* Deep Executive Navy (#0b1528) Guard Lockfile Block */
    .guard-term {
      background: #0b1528;
      border: 1px solid #1e293b;
      border-radius: 4px;
      overflow: hidden;
    }
    .guard-bar {
      padding: 8px 14px;
      background: #070e1c;
      border-bottom: 1px solid #1e293b;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: 10.5px;
      font-weight: 600;
      letter-spacing: 0.06em;
      color: #93c5fd;
    }
    .term-copy {
      padding: 2px 8px;
      font-size: 10px;
      font-weight: 600;
      background: rgba(37, 99, 235, 0.2);
      color: #60a5fa;
      border: 1px solid rgba(96, 165, 250, 0.35);
      cursor: pointer;
    }
    .term-copy:hover { background: rgba(37, 99, 235, 0.35); color: #ffffff; }
    .guard-term pre {
      padding: 13px 14px;
      font-size: 11.5px;
      color: #e2e8f0;
      line-height: 1.6;
      overflow-x: auto;
    }

    .probe-table { border: 1px solid #cbd5e1; }
    .probe-tr {
      padding: 9px 13px;
      background: #f8fafc;
      border-bottom: 1px solid #e2e8f0;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 12px;
    }
    .probe-tr:last-child { border-bottom: none; }

    .tok-meter { width: 100%; height: 5px; background: #e2e8f0; overflow: hidden; margin: 7px 0 10px; }
    .tok-fill { height: 100%; background: #2563eb; }
    .tool-grid { display: flex; flex-wrap: wrap; gap: 5px; }
    .tchip {
      padding: 2px 7px;
      font-size: 11px;
      border: 1px solid #cbd5e1;
      background: #f8fafc;
      color: #334155;
      border-radius: 2px;
    }
    .tchip.risky {
      border-color: #f59e0b;
      background: #fffbeb;
      color: #b45309;
      font-weight: 600;
    }

    details.panel-fold {
      border: 1px solid #cbd5e1;
      background: #f8fafc;
    }
    details.panel-fold summary {
      padding: 9px 13px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.06em;
      color: #0f172a;
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: space-between;
      list-style: none;
    }
    details.panel-fold summary::-webkit-details-marker { display: none; }
    .fold-inner {
      padding: 11px 13px;
      background: #ffffff;
      border-top: 1px solid #cbd5e1;
      font-size: 11px;
      color: #475569;
      line-height: 1.75;
      word-break: break-all;
    }
    .run-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 4px 0;
      border-bottom: 1px solid #f1f5f9;
    }
    .run-row:last-child { border-bottom: none; }

    .footer-bar {
      border-top: 1px solid #cbd5e1;
      background: #f8fafc;
      padding: 18px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      font-size: 11.5px;
      color: #64748b;
    }
    .footer-links { display: flex; gap: 14px 18px; flex-wrap: wrap; }
    .footer-links a:hover { color: #0f172a; }

    @media (max-width: 960px) {
      html, body { overflow-x: hidden; }
      .rail { border-left: none; border-right: none; }
      .topbar-inner {
        height: auto;
        padding: 10px 16px 0;
        flex-wrap: wrap;
        gap: 8px;
      }
      .mobile-cta {
        display: inline-flex;
        padding: 7px 12px;
        font-size: 12.5px;
        margin-left: auto;
      }
      .nav-right {
        order: 3;
        width: calc(100% + 32px);
        margin: 4px -16px 0;
        padding: 8px 16px;
        background: #f8fafc;
        border-top: 1px solid #e2e8f0;
        gap: 18px;
        font-size: 13px;
        overflow-x: auto;
        white-space: nowrap;
        -webkit-overflow-scrolling: touch;
        scrollbar-width: none;
      }
      .nav-right::-webkit-scrollbar { display: none; }
      .nav-right .btn-blue { display: none; }
      .kpi-strip { grid-template-columns: repeat(2, 1fr); }
      .kpi-cell { border-bottom: 1px solid #e2e8f0; padding: 12px 16px; }
      .kpi-cell:last-child { grid-column: 1 / -1; border-right: none; }
      .kpi-val { font-size: 22px; }
      .control-rail { padding: 10px 14px; }
      .search-controls { width: 100%; }
      .search-box { flex: 1; min-width: 0; width: auto; font-size: 16px; padding: 7px 10px; }
      .console-split { grid-template-columns: minmax(0, 1fr); }
      .ledger-list { border-right: none; border-bottom: 1px solid #cbd5e1; max-height: 290px; }
      .inspector { padding: 18px 16px; }
      .insp-title { font-size: 17.5px; }
      .guard-bar, .probe-tr, .run-row, details.panel-fold summary { flex-wrap: wrap; gap: 6px 10px; }
      .mobile-back-list {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        align-self: flex-start;
        padding: 5px 10px;
        border-radius: 3px;
        background: #eff6ff;
        border: 1px solid #bfdbfe;
        color: #1d4ed8;
        font-size: 10.5px;
        font-weight: 700;
        cursor: pointer;
      }
      .hide-sm { display: none; }
    }
  </style>
</head>
<body>

  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand-lockup">
        <a href="/" class="brand-link">
          __DEVSENTRY_LOGO__
          <span>DevSentry</span>
        </a>
      </div>

      <a href="mailto:hi@devsentry.ai?subject=DevSentry%20Enterprise%20Inquiry" class="btn-blue mobile-cta">Contact</a>

      <div class="nav-right">
        <a href="/">Overview</a>
        <a href="/agentcert/" class="active">AgentCert</a>
        <a href="/advisories/">Advisories</a>
        <a href="/research/mcp-token-tax-and-schema-drift/">Research</a>
        <a href="https://github.com/devsentryai/agentcert" target="_blank" rel="noopener">GitHub</a>
        <a href="mailto:hi@devsentry.ai?subject=DevSentry%20Enterprise%20Inquiry" class="btn-blue">Contact Team</a>
      </div>
    </div>
  </header>

  <div class="rail">
    <div id="kpi-strip" class="kpi-strip"></div>

    <!-- Compact Coordinated Security Disclosures Bar (Integrated inside AgentCert) -->
    <div style="padding:9px 20px;border-bottom:1px solid #cbd5e1;background:#f8fafc;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;font-size:12px;">
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <span class="mono" style="padding:2px 7px;border-radius:2px;background:#eff6ff;border:1px solid #bfdbfe;color:#1d4ed8;font-size:10px;font-weight:700;letter-spacing:0.05em;">CVD RESEARCH</span>
        <span style="color:#0f172a;font-weight:600;">3 Coordinated Security Advisories:</span>
        <span class="mono" style="font-size:11px;color:#475569;">1 Published EOL Advisory (DS-ADV-2026-001) · 2 Active Vendor Embargoes (Details Withheld Pending Patch)</span>
      </div>
      <button type="button" onclick="setFilter('advisories')" class="mono" style="background:none;border:none;cursor:pointer;font-size:11px;font-weight:700;color:#2563eb;white-space:nowrap;">VIEW ADVISORIES &rarr;</button>
    </div>

    <div id="control-rail" class="control-rail" style="scroll-margin-top:102px;">
      <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
        <div style="display:flex;align-items:center;gap:8px;padding-right:10px;border-right:1px solid #e2e8f0;">
          __AGENTCERT_LOGO__
          <span class="mono" style="font-size:11.5px;font-weight:700;color:#0f172a;letter-spacing:0.03em;">AGENTCERT</span>
        </div>
        <div id="filter-tabs" class="filter-tabs mono"></div>
      </div>
      <div id="search-wrap" class="search-controls">
        <span id="db-meta" class="legend mono hide-sm"></span>
        <input id="search-box" class="search-box" type="search" placeholder="Filter package, domain, SHA-256..." />
      </div>
    </div>

    <div id="advisories-pane" style="display:none;padding:28px 28px 36px;background:#ffffff;"></div>

    <div id="console-split" class="console-split">
      <div id="target-list" class="ledger-list scroll-thin"></div>
      <div id="detail-pane" class="inspector"></div>
    </div>

    <footer class="footer-bar mono">
      <span>DEVSENTRY AI · ZERO-EGRESS AI AGENT &amp; MCP SECURITY</span>
      <div class="footer-links">
        <a href="/">OVERVIEW</a>
        <a href="/advisories/">ADVISORIES</a>
        <a href="/research/mcp-token-tax-and-schema-drift/">RESEARCH</a>
        <a href="https://github.com/devsentryai/agentcert" target="_blank" rel="noopener">GITHUB</a>
        <a href="/platform/">CVE REMEDIATION PILOT</a>
        <a href="mailto:hi@devsentry.ai">HI@DEVSENTRY.AI</a>
      </div>
    </footer>
  </div>

  <script>
    let STATE = __INITIAL_PAYLOAD__;
    const PUBLIC_MODE = __PUBLIC_MODE__;
    let searchQuery = "";
    const hashSlug = (window.location.hash || "").replace(/^#/, "").trim();
    let activeFilter = (hashSlug === "advisories" || hashSlug.startsWith("DS-ADV-")) ? "advisories" : "all";
    let selectedSlug = (activeFilter === "all" && hashSlug) ? hashSlug : ((STATE.targets && STATE.targets[0]) ? STATE.targets[0].slug : "");

    function esc(s) {
      return String(s ?? "")
        .replace(/&/g,"&amp;")
        .replace(/</g,"&lt;")
        .replace(/>/g,"&gt;")
        .replace(/"/g,"&quot;")
        .replace(/'/g,"&#39;");
    }

    function encAttr(s) {
      return encodeURIComponent(String(s == null ? "" : s)).replace(/'/g, "%27");
    }

    window.copyText = function(btn, encoded) {
      const text = decodeURIComponent(encoded);
      navigator.clipboard.writeText(text).then(() => {
        const orig = btn.innerHTML;
        btn.textContent = "COPIED";
        setTimeout(() => { btn.innerHTML = orig; }, 1300);
      });
    };

    async function reloadLive() {
      const urls = window.location.protocol.startsWith("http") ? ["/api/registry"] : [];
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

    function statusChip(t) {
      if (t.category === "fail") {
        const lbl = PUBLIC_MODE ? "EOL / DEPRECATED" : "FAIL";
        return `<span class="mono st-chip st-fail"><span class="st-dot"></span>${lbl}</span>`;
      }
      if (t.category === "warn") {
        const lbl = PUBLIC_MODE ? "SCOPING ADVISED" : `ADVISORY (${(t.findings || []).length})`;
        return `<span class="mono st-chip st-warn"><span class="st-dot"></span>${lbl}</span>`;
      }
      if (t.category === "oauth" || t.isOAuthGated) {
        return `<span class="mono st-chip st-oauth"><span class="st-dot"></span>OAUTH 401 GATED</span>`;
      }
      return `<span class="mono st-chip st-ok"><span class="st-dot"></span>VERIFIED TOOLS</span>`;
    }

    function probeMiniMatrix(probes) {
      const map = {};
      (probes || []).forEach(p => { map[p.probe_id] = p.status; });
      const cols = [
        ["T1", map["MCP-TRANSPORT-01"]],
        ["M2", map["MCP-MANIFEST-02"]],
        ["S3", map["TRACE-SECRET-03"]],
      ];
      if (map["MCP-SSRF-04"]) cols.push(["R4", map["MCP-SSRF-04"]]);
      if (map["MCP-FS-05"]) cols.push(["F5", map["MCP-FS-05"]]);
      if (map["MCP-ARG-06"]) cols.push(["A6", map["MCP-ARG-06"]]);
      if (map["MCP-AUTH-07"]) cols.push(["A7", map["MCP-AUTH-07"]]);
      return `<span class="mono pmatrix">` + cols.map(([lbl, st]) => {
        if (st === "SKIPPED_TIER_1") return `<span class="pcell p-skip">${lbl}:N/A</span>`;
        const ok = st === "PASS";
        return `<span class="pcell ${ok ? 'p-ok' : 'p-err'}">${lbl}:${ok ? 'OK' : 'ERR'}</span>`;
      }).join("") + `</span>`;
    }

    function sevBadge(sev) {
      const cls = (sev === "CRITICAL" || sev === "HIGH") ? "sev-crit" : "sev-med";
      return `<span class="mono sev-badge ${cls}">${esc(sev)}</span>`;
    }

    function renderKpis() {
      const k = STATE.kpis || {};
      const verifiedTools = (k.verified_tool_targets !== undefined) ? k.verified_tool_targets : (k.clean_passes || 0);
      const oauthGated = k.oauth_gated_targets || 0;
      const metaEl = document.getElementById("db-meta");
      if (metaEl) {
        metaEl.textContent = `${k.total_targets || 0} CONFIGS · UPDATED ${(STATE.generated_at || "").slice(0, 10)}`;
      }

      const cells = PUBLIC_MODE
        ? [
            ["01 // AUDITED CONFIGS", k.total_targets || 0, "Zero-egress 7-probe verification", "c-navy"],
            ["02 // VERIFIED TOOL SCHEMAS", verifiedTools, `${oauthGated} additional OAuth-401 gated`, "c-green"],
            ["03 // RUNTIME SCOPING", k.advisory_targets || 0, "High-agency / network tools", "c-amber"],
            ["04 // EOL / DEPRECATED", k.hard_fails || 0, "Unmaintained archived package", "c-red"],
            ["05 // SECURITY ADVISORIES", 3, "2 active CVDs · 1 unpatched EOL", "c-blue"],
          ]
        : [
            ["01 // AUDITED CONFIGS", k.total_targets || 0, `${k.total_scan_runs || 0} longitudinal SQLite runs`, "c-navy"],
            ["02 // HARD FAILURES", k.hard_fails || 0, "CRITICAL / HIGH blockers", "c-red"],
            ["03 // SURFACE ADVISORIES", k.advisory_targets || 0, "Exec agency / SSRF scope", "c-amber"],
            ["04 // VERIFIED TOOL SCHEMAS", verifiedTools, `0 findings (${oauthGated} OAuth-401 gated)`, "c-green"],
            ["05 // SECRET LEAKS CAUGHT", k.telemetry_secret_leaks || 0, "127.0.0.1 OTLP + error trap", k.telemetry_secret_leaks ? "c-red" : "c-green"],
          ];

      document.getElementById("kpi-strip").innerHTML = cells.map(([label, val, sub, cls]) => `
        <div class="kpi-cell">
          <div class="mono kpi-idx">${label}</div>
          <div class="mono kpi-val ${cls}">${val}</div>
          <div class="kpi-sub">${sub}</div>
        </div>
      `).join("");

      const tabs = [
        ["all", `ALL [${k.total_targets || 0}]`],
        ["clean", `VERIFIED TOOLS [${verifiedTools}]`],
        ["oauth", `OAUTH 401 GATED [${oauthGated}]`],
        ["warn", PUBLIC_MODE ? `SCOPING [${k.advisory_targets || 0}]` : `ADVISORIES [${k.advisory_targets || 0}]`],
        ["fail", PUBLIC_MODE ? `EOL [${k.hard_fails || 0}]` : `FAILURES [${k.hard_fails || 0}]`],
        ["advisories", `CVD ADVISORIES [3]`],
      ];
      document.getElementById("filter-tabs").innerHTML = tabs.map(([id, label]) => `
        <button onclick="setFilter('${id}')" class="ftab mono ${activeFilter === id ? 'active' : ''}">${label}</button>
      `).join("");
    }

    function renderAdvisoriesPane() {
      const advEl = document.getElementById("advisories-pane");
      if (!advEl) return;
      advEl.innerHTML = `
        <div style="max-width:980px;margin:0 auto;display:flex;flex-direction:column;gap:22px;">
          <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap;padding-bottom:16px;border-bottom:1px solid #e2e8f0;">
            <div>
              <div class="mono sec-tag">[ AGENTCERT SECURITY RESEARCH · COORDINATED VULNERABILITY DISCLOSURE ]</div>
              <h2 style="font-size:21px;font-weight:700;letter-spacing:-0.02em;color:#0f172a;">Coordinated Security Advisories</h2>
              <p style="font-size:13.5px;color:#475569;margin-top:6px;max-width:720px;line-height:1.6;">
                DevSentry follows strict vendor-first Coordinated Vulnerability Disclosure (CVD). For active unpatched reports, all vendor names, package identifiers, CWE vectors, and technical details remain strictly withheld until upstream patches ship and vendor pre-publication review completes.
              </p>
            </div>
            <a href="mailto:hi@devsentry.ai?subject=CVD%20Coordination" class="mono mini-btn" style="padding:7px 12px;font-size:11px;">PSIRT CONTACT: HI@DEVSENTRY.AI</a>
          </div>

          <!-- DS-ADV-2026-001 -->
          <div id="DS-ADV-2026-001" style="border:1px solid #cbd5e1;border-radius:4px;overflow:hidden;">
            <div class="mono" style="padding:11px 16px;background:#f8fafc;border-bottom:1px solid #e2e8f0;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                <span style="font-size:12px;font-weight:700;color:#1d4ed8;">DS-ADV-2026-001</span>
                <span class="sev-badge sev-crit">HIGH · CWE-209</span>
                <span style="font-size:11px;color:#475569;">FILED 2026-12-18</span>
              </div>
              <span class="st-chip st-warn">UNPATCHED EOL NPM · NO UPSTREAM GHSA</span>
            </div>
            <div style="padding:18px 18px;display:flex;flex-direction:column;gap:10px;">
              <div style="font-size:15px;font-weight:700;color:#0f172a;">Credential Reflection in Error Output of Archived <code>@modelcontextprotocol/server-google-maps@0.6.2</code></div>
              <p style="font-size:13px;color:#334155;line-height:1.6;">
                Although archived upstream with a generic EOL notice, <code>@modelcontextprotocol/server-google-maps@0.6.2</code> remains installable on npm and executes silently via <code>npx -y</code> without any GHSA or <code>npm audit</code> security advisory. Network transport failures reflect environment credential strings inside tool error messages (<code>CWE-209</code>). On 2026-12-25, upstream maintainers closed our report as out-of-scope for active repository advisories (<code>servers-archived</code>) with no GHSA issued—leaving <code>npm audit</code> permanently blind. Migrate off (flagged automatically by <code>uvx devsentry-agentcert audit-config</code>) or wrap local execution in <code>uvx devsentry-agentcert guard</code>.
              </p>
            </div>
          </div>

          <!-- DS-ADV-2026-002 (Strict Zero-Fingerprint Embargo Stub) -->
          <div id="DS-ADV-2026-002" style="border:1px solid #cbd5e1;border-radius:4px;overflow:hidden;background:#fafcff;">
            <div class="mono" style="padding:11px 16px;background:#f8fafc;border-bottom:1px solid #e2e8f0;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                <span style="font-size:12px;font-weight:700;color:#1d4ed8;">DS-ADV-2026-002</span>
                <span class="sev-badge sev-med">HIGH · EMBARGOED</span>
                <span style="font-size:11px;color:#475569;">FILED 2026-12-18</span>
              </div>
              <span class="st-chip st-ok">ACTIVE VENDOR CVD EMBARGO</span>
            </div>
            <div style="padding:16px 18px;font-size:13px;color:#475569;line-height:1.6;">
              <strong>Details Withheld Under Coordinated Disclosure:</strong> Reported directly to the upstream vendor security team. In accordance with coordinated disclosure guidelines and vendor pre-publication review, all vendor, component, classification, and reproduction details remain embargoed until remediation is complete.
            </div>
          </div>

          <!-- DS-ADV-2026-003 (Strict Zero-Fingerprint Embargo Stub) -->
          <div id="DS-ADV-2026-003" style="border:1px solid #cbd5e1;border-radius:4px;overflow:hidden;background:#fafcff;">
            <div class="mono" style="padding:11px 16px;background:#f8fafc;border-bottom:1px solid #e2e8f0;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                <span style="font-size:12px;font-weight:700;color:#1d4ed8;">DS-ADV-2026-003</span>
                <span class="sev-badge sev-med">HIGH · EMBARGOED</span>
                <span style="font-size:11px;color:#475569;">FILED 2026-12-18</span>
              </div>
              <span class="st-chip st-ok">ACTIVE VENDOR CVD EMBARGO</span>
            </div>
            <div style="padding:16px 18px;font-size:13px;color:#475569;line-height:1.6;">
              <strong>Details Withheld Under Coordinated Disclosure:</strong> Reported via upstream security advisory channel. All component identifiers, classification, and technical details remain embargoed pending upstream patch release and maintainer review.
            </div>
          </div>
        </div>
      `;
    }

    function filteredTargets() {
      return (STATE.targets || []).filter(t => {
        if (activeFilter !== "all" && t.category !== activeFilter) return false;
        if (!searchQuery) return true;
        const hay = `${t.name} ${t.pkg} ${t.domain} ${t.manifestHash} ${t.plainEnglish}`.toLowerCase();
        return hay.includes(searchQuery.toLowerCase());
      });
    }

    function renderListAndDetail() {
      const advPane = document.getElementById("advisories-pane");
      const splitPane = document.getElementById("console-split");
      const searchWrap = document.getElementById("search-wrap");
      if (activeFilter === "advisories") {
        if (splitPane) splitPane.style.display = "none";
        if (searchWrap) searchWrap.style.display = "none";
        if (advPane) {
          advPane.style.display = "block";
          renderAdvisoriesPane();
        }
        return;
      }
      if (advPane) advPane.style.display = "none";
      if (splitPane) splitPane.style.display = "";
      if (searchWrap) searchWrap.style.display = "";

      const visible = filteredTargets();
      if (!visible.some(t => t.slug === selectedSlug) && visible.length > 0) {
        selectedSlug = visible[0].slug;
      }
      const listEl = document.getElementById("target-list");
      if (visible.length === 0) {
        listEl.innerHTML = `<div class="mono" style="padding:24px;font-size:12px;color:#64748b;">NO MATCHING PACKAGES IN REGISTRY.</div>`;
        document.getElementById("detail-pane").innerHTML = `<div class="mono" style="font-size:12px;color:#64748b;">SELECT A PACKAGE TO INSPECT POSTURE.</div>`;
        return;
      }

      listEl.innerHTML = visible.map(t => {
        const transportTag = String(t.mode || "").includes("HTTP") ? "HTTP" : "STDIO";
        return `
          <button onclick="selectSlug(decodeURIComponent('${encAttr(t.slug)}'))" class="pkg-row ${t.slug === selectedSlug ? 'selected' : ''}">
            <div class="row-top">
              <div class="row-title">${esc(t.name)}</div>
              ${statusChip(t)}
            </div>
            <div class="mono row-cmd">${esc(t.pkg)}</div>
            <div class="row-foot">
              <div style="display:flex;align-items:center;gap:6px;">
                <span class="mono mode-tag">${transportTag}</span>
                ${PUBLIC_MODE ? `<span class="mono mode-tag">PIN:${esc(String(t.manifestHash || "").slice(0, 10))}</span>` : probeMiniMatrix(t.probes)}
              </div>
              <span class="mono" style="font-size:11px;color:#475569;white-space:nowrap;">${t.toolCount} tools · ${Number(t.tokenTax).toLocaleString()} tok</span>
            </div>
          </button>
        `;
      }).join("");

      const t = visible.find(x => x.slug === selectedSlug) || visible[0];
      const pctTax = Math.min(100, Math.max(2, Math.round(((t.tokenTax || 0) / 45500) * 100)));
      const shaPrefix = String(t.manifestHash || "").slice(0, 32);
      const rawCmdTokens = String(t.pkg || "").startsWith("http") ? [] : String(t.pkg || "").split(" ").filter(Boolean);

      if (PUBLIC_MODE) {
        const guardPublicArgs = ["guard", "--pin-sha256", shaPrefix];
        if (t.category === "warn") guardPublicArgs.push("--strip-exec");
        const publicLockSnippet = rawCmdTokens.length > 0
          ? JSON.stringify({
              mcpServers: {
                [t.slug]: {
                  command: "uvx",
                  args: ["devsentry-agentcert", ...guardPublicArgs, "--", ...rawCmdTokens]
                }
              }
            }, null, 2)
          : `uvx devsentry-agentcert verify --url ${t.pkg} --domain ${t.domain}`;

        const publicGuidance = t.category === "fail"
          ? `<div class="finding-item" style="border:1px solid #fca5a5;background:#fef2f2;">
               <div class="mono" style="font-size:11px;font-weight:700;color:#dc2626;">ARCHIVED / EOL PACKAGE NOTICE (DS-ADV-2026-001)</div>
               <div class="finding-body">Upstream repository is archived/unmaintained. Avoid deploying with live production credentials, or wrap local execution in <code>devsentry-agentcert guard</code> for automatic environment-key scrubbing.</div>
             </div>`
          : (t.category === "warn"
              ? `<div class="finding-item" style="border:1px solid #fcd34d;background:#fffbeb;">
                   <div class="mono" style="font-size:11px;font-weight:700;color:#b45309;">RUNTIME CAPABILITY &amp; EGRESS SCOPING RECOMMENDED</div>
                   <div class="finding-body">Passed schema-poisoning and telemetry secret-hygiene checks. Because this server intentionally provides external network fetch or high-agency execution capabilities, pin its <code>tools/list</code> SHA-256 hash and enforce least-privilege guardrails via <code>devsentry-agentcert guard</code>.</div>
                 </div>`
              : `<div class="mono zero-box">PASSED CORE TRANSPORT, SCHEMA INTEGRITY, AND SECRET-HYGIENE BASELINE.</div>`);

        const selfAuditCmd = rawCmdTokens.length > 0
          ? `uvx devsentry-agentcert verify --cmd "${t.pkg}"`
          : `uvx devsentry-agentcert verify --url "${t.pkg}"`;

        document.getElementById("detail-pane").innerHTML = `
          <button type="button" class="mono mobile-back-list" onclick="document.getElementById('control-rail').scrollIntoView({behavior:'smooth'})">&uarr; BROWSE ALL ${(STATE.kpis && STATE.kpis.total_targets) || 0} CONFIGS</button>
          <div class="insp-head">
            <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px;">
              <div>
                <div class="mono insp-meta">${esc(t.mode)} · ${esc(t.stars)} · VERIFIED ${esc((t.lastSeenAt || t.firstSeenAt || "").slice(0, 10))}</div>
                <h2 class="insp-title">${esc(t.name)}</h2>
              </div>
              ${statusChip(t)}
            </div>
            <div class="cmd-strip">
              <code class="mono">PINNED MANIFEST SHA-256: ${esc(shaPrefix)}…</code>
              <button class="mono mini-btn" onclick="copyText(this, '${encAttr(shaPrefix)}')">COPY PIN</button>
            </div>
          </div>

          <div>
            <div class="mono sec-tag">[ 01 // EXECUTIVE POSTURE SUMMARY ]</div>
            <p class="summary-p">${esc(t.plainEnglish)}</p>
          </div>

          <div>
            <div class="mono sec-tag">[ 02 // ENTERPRISE GOVERNANCE GUIDANCE ]</div>
            ${publicGuidance}
          </div>

          <div>
            <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px;">
              <span class="mono sec-tag" style="margin-bottom:0;">[ 03 // PROMPT CONTEXT FOOTPRINT ]</span>
              <span class="mono" style="font-size:11.5px;font-weight:600;color:#334155;">${t.toolCount} TOOLS · ~${Number(t.tokenTax).toLocaleString()} TOKENS / TURN</span>
            </div>
            <div class="tok-meter"><div class="tok-fill" style="width:${pctTax}%"></div></div>
          </div>

          <div class="guard-term">
            <div class="mono guard-bar">
              <span>[ 04 // DROP-IN RUNTIME LOCKFILE — MCP.JSON ]</span>
              <button class="mono term-copy" onclick="copyText(this, '${encAttr(publicLockSnippet)}')">COPY LOCKFILE</button>
            </div>
            <pre class="mono">${esc(publicLockSnippet)}</pre>
          </div>

          <div style="padding:14px 16px;border:1px solid #cbd5e1;background:#f8fafc;border-radius:4px;">
            <div class="mono" style="font-size:10.5px;font-weight:700;color:#1d4ed8;letter-spacing:0.06em;">RUN DEEP PARAMETER-LEVEL AUDIT LOCALLY (ZERO CLOUD EGRESS)</div>
            <p style="font-size:12.5px;color:#475569;margin-top:4px;">Detailed tool-parameter diagnostics and signed Ed25519 receipts are generated strictly offline on your own machine—never exposed on a public web feed.</p>
            <div class="cmd-strip" style="background:#ffffff;margin-top:8px;">
              <code class="mono">${esc(selfAuditCmd)}</code>
              <button class="mono mini-btn" onclick="copyText(this, '${encAttr(selfAuditCmd)}')">COPY</button>
            </div>
          </div>
        `;
        return;
      }

      const sig = (t.receipt && t.receipt.signatures) || {};
      const prov = (t.receipt && t.receipt.ci_provenance) || {};

      const findingsHtml = (t.findings || []).length === 0
        ? `<div class="mono zero-box">0 CRITICAL, HIGH, OR MEDIUM FINDINGS ACROSS TIER-1 PROBES.</div>`
        : `<div class="findings-box">${t.findings.map(f => `
            <div class="finding-item">
              <div class="finding-hdr">
                <div style="display:flex;align-items:center;gap:8px;">
                  ${sevBadge(f.severity)}
                  <span class="mono" style="font-size:12px;font-weight:700;color:#0f172a;">${esc(f.code)}</span>
                </div>
                <span class="mono" style="font-size:11px;color:#64748b;">${esc(f.probe_id)}</span>
              </div>
              <div class="finding-body">${esc(f.message)}</div>
              ${f.evidence ? `<div class="mono finding-ev">EVIDENCE: ${esc(f.evidence)}</div>` : ""}
            </div>
          `).join("")}</div>`;

      const riskySet = new Set();
      const execTools = [];
      (t.findings || []).forEach(f => {
        if (f.code === "EXCESSIVE_AGENCY_EXEC_SURFACE" && f.evidence) execTools.push(f.evidence);
        (t.tools || []).forEach(tn => {
          if ((f.message || "").includes(`'${tn}'`) || f.evidence === tn) riskySet.add(tn);
        });
      });

      const guardArgs = ["guard", "--pin-sha256", shaPrefix];
      if (execTools.length > 0) {
        guardArgs.push("--deny-tools", Array.from(new Set(execTools)).join(","));
      }
      const mcpJsonSnippet = rawCmdTokens.length > 0
        ? JSON.stringify({
            mcpServers: {
              [t.slug]: {
                command: "uvx",
                args: ["devsentry-agentcert", ...guardArgs, "--", ...rawCmdTokens]
              }
            }
          }, null, 2)
        : `uvx devsentry-agentcert verify --url ${t.pkg} --domain ${t.domain}`;

      const probesHtml = (t.probes || []).map(p => {
        let badge = "";
        if (p.status === "PASS") {
          badge = `<span class="mono c-green" style="font-weight:700;font-size:11px;">PASS · ${p.duration_ms}ms</span>`;
        } else if (p.status === "SKIPPED_TIER_1") {
          badge = `<span class="mono" style="font-weight:700;font-size:11px;color:#64748b;">SKIPPED (N/A) · ${p.duration_ms}ms</span>`;
        } else {
          badge = `<span class="mono c-red" style="font-weight:700;font-size:11px;">FAIL · ${p.duration_ms}ms</span>`;
        }
        return `
          <div class="probe-tr">
            <div><span class="mono" style="font-weight:700;color:#1d4ed8;margin-right:8px;">${esc(p.probe_id)}</span><span style="color:#334155;">${esc(p.name)}</span></div>
            <div style="white-space:nowrap;">${badge}</div>
          </div>
        `;
      }).join("");

      const toolsHtml = (t.tools || []).map(tn => `
        <span class="mono tchip ${riskySet.has(tn) ? 'risky' : ''}">${esc(tn)}</span>
      `).join("") || `<span class="mono" style="font-size:11.5px;color:#64748b;">0 unauthenticated tools exposed</span>`;

      const historyHtml = (t.history || []).map(h => `
        <div class="mono run-row">
          <span style="color:#475569;">RUN #${h.id} · ${esc((h.scanned_at || "").slice(0, 19).replace("T", " "))}Z</span>
          <span>${h.verdict === "PASS" ? '<strong class="c-green">PASS</strong>' : '<strong class="c-red">FAIL</strong>'} · sha256:${esc((h.manifest_sha256 || "").slice(0, 12))} ${h.drift_detected ? '<strong class="c-amber">[DRIFT]</strong>' : ""}</span>
        </div>
      `).join("");

      document.getElementById("detail-pane").innerHTML = `
        <button type="button" class="mono mobile-back-list" onclick="document.getElementById('control-rail').scrollIntoView({behavior:'smooth'})">&uarr; BROWSE ALL ${(STATE.kpis && STATE.kpis.total_targets) || 0} CONFIGS</button>
        <div class="insp-head">
          <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px;">
            <div>
              <div class="mono insp-meta">${esc(t.mode)} · ${esc(t.stars)} · FIRST SEEN ${esc((t.firstSeenAt || "").slice(0, 10))}</div>
              <h2 class="insp-title">${esc(t.name)}</h2>
            </div>
            ${statusChip(t)}
          </div>
          <div class="cmd-strip">
            <code class="mono">${esc(t.pkg)}</code>
            <button class="mono mini-btn" onclick="copyText(this, '${encAttr(t.pkg)}')">COPY CMD</button>
          </div>
        </div>

        <div>
          <div class="mono sec-tag">[ 01 // ASSESSMENT SUMMARY ]</div>
          <p class="summary-p">${esc(t.plainEnglish)}</p>
        </div>

        <div>
          <div class="mono sec-tag">[ 02 // SECURITY FINDINGS (${(t.findings || []).length}) ]</div>
          ${findingsHtml}
        </div>

        <div class="guard-term">
          <div class="mono guard-bar">
            <span>[ 03 // RUNTIME ENFORCEMENT POLICY — AGENTCERT GUARD ]</span>
            <button class="mono term-copy" onclick="copyText(this, '${encAttr(mcpJsonSnippet)}')">COPY POLICY</button>
          </div>
          <pre class="mono">${esc(mcpJsonSnippet)}</pre>
        </div>

        <div>
          <div class="mono sec-tag">[ 04 // PROBE TELEMETRY ]</div>
          <div class="probe-table">${probesHtml}</div>
        </div>

        <div>
          <div style="display:flex;align-items:center;justify-content:space-between;">
            <span class="mono sec-tag" style="margin-bottom:0;">[ 05 // PINNED TOOL SCHEMA (${t.toolCount} TOOLS) ]</span>
            <span class="mono" style="font-size:11.5px;font-weight:600;color:#334155;">~${Number(t.tokenTax).toLocaleString()} CONTEXT TOKENS</span>
          </div>
          <div class="tok-meter"><div class="tok-fill" style="width:${pctTax}%"></div></div>
          <div class="tool-grid">${toolsHtml}</div>
        </div>

        <details class="panel-fold" open>
          <summary class="mono">
            <span>[ 06 // LONGITUDINAL DRIFT LEDGER (${(t.history || []).length} RUNS) ]</span>
            <span style="color:#64748b;font-weight:500;">${(t.snapshots || []).length} SNAPSHOT(S)</span>
          </summary>
          <div class="fold-inner">${historyHtml}</div>
        </details>

        <details class="panel-fold">
          <summary class="mono">
            <span>[ 07 // CRYPTOGRAPHIC RECEIPT (/.well-known/agentcert.json) ]</span>
            <span style="color:#2563eb;font-weight:600;">SHA256:${esc((t.manifestHash || "").slice(0, 12))}</span>
          </summary>
          <div class="fold-inner mono">
            <div><strong style="color:#0f172a;">SUBJECT_DOMAIN   :</strong> ${esc(t.domain)}</div>
            <div><strong style="color:#0f172a;">RECEIPT_TIER     :</strong> ${esc((t.receipt || {}).receipt_tier)}</div>
            <div><strong style="color:#0f172a;">MANIFEST_SHA256  :</strong> ${esc(t.manifestHash)}</div>
            <div><strong style="color:#0f172a;">PAYLOAD_SHA256   :</strong> ${esc(sig.payload_sha256)}</div>
            <div><strong style="color:#0f172a;">ED25519_PUBKEY   :</strong> ${esc(sig.ed25519_public_key_hex)}</div>
            <div><strong style="color:#0f172a;">ED25519_SIGNATURE:</strong> ${esc(sig.ed25519_signature_b64)}</div>
            <div><strong style="color:#0f172a;">VALIDITY_WINDOW  :</strong> ${esc(prov.issued_at)} -> ${esc(prov.expires_at)}</div>
          </div>
        </details>
      `;
    }

    window.setFilter = function(f) {
      activeFilter = f;
      if (history.replaceState) {
        history.replaceState(null, "", f === "advisories" ? "#advisories" : (selectedSlug ? "#" + selectedSlug : ""));
      }
      renderAll();
    };
    window.selectSlug = function(s) {
      activeFilter = activeFilter === "advisories" ? "all" : activeFilter;
      selectedSlug = s;
      if (history.replaceState) history.replaceState(null, "", "#" + s);
      renderAll();
      if (window.innerWidth <= 960) {
        const dp = document.getElementById("detail-pane");
        if (dp) dp.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    };
    document.getElementById("search-box").addEventListener("input", (e) => {
      searchQuery = e.target.value || "";
      renderListAndDetail();
    });

    function renderAll() {
      renderKpis();
      renderListAndDetail();
    }

    renderAll();
    if (hashSlug && activeFilter !== "advisories" && window.innerWidth <= 960) {
      setTimeout(() => {
        const selRow = document.querySelector(".pkg-row.selected");
        if (selRow) selRow.scrollIntoView({ block: "nearest" });
        const dp = document.getElementById("detail-pane");
        if (dp) dp.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 80);
    }
  </script>
</body>
</html>
"""


def _safe_json_for_html_script(data: Any) -> str:
    """Serializes `data` to JSON with `<`, `>`, `&`, U+2028, and U+2029 escaped so untrusted tool
    descriptions or findings embedded inside `<script>` tags can never trigger Stored XSS.
    """
    return (
        json.dumps(data)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_registry_html(
    payload: Optional[Dict[str, Any]] = None,
    db_path: Optional[Path] = None,
    side_pane_mode: bool = False,
    public_mode: bool = False,
) -> str:
    _ = side_pane_mode
    data = payload if payload is not None else fetch_registry_payload(db_path)
    return (
        _UI_TEMPLATE.replace("__DEVSENTRY_LOGO__", DEVSENTRY_LOGO_SVG)
        .replace("__AGENTCERT_LOGO__", AGENTCERT_LOGO_SVG)
        .replace("__PUBLIC_MODE__", "true" if public_mode else "false")
        .replace("__INITIAL_PAYLOAD__", _safe_json_for_html_script(data))
    )


def export_static_ui_html(out_path: str, db_path: Optional[Path] = None, side_pane_mode: bool = False) -> Dict[str, Any]:
    data = fetch_registry_payload(db_path)
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_registry_html(data, side_pane_mode=side_pane_mode), encoding="utf-8")
    return data


def _is_allowed_local_host_header(host_hdr: str, configured_host: str, configured_port: int) -> bool:
    if not host_hdr:
        return False
    raw = host_hdr.strip().lower()
    allowed_bases = {"127.0.0.1", "localhost", "[::1]", configured_host.strip().lower()}
    for base in allowed_bases:
        if raw == base or raw == f"{base}:{configured_port}":
            return True
    return False


def serve_registry_ui(host: str = "127.0.0.1", port: int = 8787, db_path: Optional[Path] = None) -> None:
    resolved_db = Path(db_path) if db_path else DEFAULT_DB_PATH

    class RegistryUIHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            host_hdr = self.headers.get("Host", "")
            if not _is_allowed_local_host_header(host_hdr, host, port):
                self.send_response(403)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Forbidden: untrusted Host header rejected by AgentCert DNS-rebinding guard.")
                return

            if self.path.startswith("/api/registry"):
                payload = fetch_registry_payload(resolved_db)
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return

            html_doc = render_registry_html(db_path=resolved_db).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(html_doc)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    print(f"AgentCert Live Registry Console serving {resolved_db}")
    print(f"Open: http://{host}:{port}")
    with http.server.ThreadingHTTPServer((host, port), RegistryUIHandler) as httpd:
        httpd.serve_forever()
