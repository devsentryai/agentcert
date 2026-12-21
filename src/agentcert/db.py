"""Longitudinal SQLite Trust Registry (`~/.agentcert/registry.db` or repo `data/registry.db`).

3-table schema designed for 1:1 zero-rewrite migration to Postgres / Cloudflare D1:
  1. `targets`            — Canonical catalog of audited MCP servers & B2B AI agents.
  2. `manifest_snapshots` — Immutable historical `tools/list` snapshots + automatic schema diffs.
  3. `scan_runs`          — Append-only cryptographic audit & probe execution ledger.
"""
from __future__ import annotations

import contextlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from agentcert.models import AgentCertReceipt, ProbeResult
from agentcert.probes.manifest import OFFLINE_JSON_BYTES_PER_TOKEN


def _resolve_default_db_path() -> Path:
    """Uses `AGENTCERT_DB_PATH` if set; otherwise uses repo `data/registry.db` in editable source
    checkouts and `~/.agentcert/registry.db` when installed into read-only `site-packages` (`uvx`/`pip`).
    """
    env_override = os.environ.get("AGENTCERT_DB_PATH")
    if env_override:
        return Path(env_override).expanduser().resolve()

    here = Path(__file__).resolve()
    parts_lower = {p.lower() for p in here.parts}
    if "site-packages" not in parts_lower and "dist-packages" not in parts_lower:
        repo_candidate = here.parent.parent.parent / "data" / "registry.db"
        if repo_candidate.exists() or (here.parent.parent.parent / "pyproject.toml").exists():
            return repo_candidate

    return Path.home() / ".agentcert" / "registry.db"


DEFAULT_DB_PATH = _resolve_default_db_path()

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS targets (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    package_or_url TEXT NOT NULL,
    domain TEXT NOT NULL,
    transport_mode TEXT NOT NULL,
    stars_or_source TEXT DEFAULT '',
    plain_english TEXT DEFAULT '',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    latest_manifest_sha256 TEXT NOT NULL,
    latest_verdict TEXT NOT NULL,
    latest_tool_count INTEGER DEFAULT 0,
    latest_token_tax INTEGER DEFAULT 0,
    total_scans INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS manifest_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_slug TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    tool_count INTEGER NOT NULL,
    estimated_context_tokens INTEGER NOT NULL,
    tools_json TEXT NOT NULL,
    diff_from_prev_json TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    FOREIGN KEY (target_slug) REFERENCES targets(slug)
);

CREATE INDEX IF NOT EXISTS idx_manifest_target ON manifest_snapshots(target_slug, captured_at DESC);

CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_slug TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    suite_version TEXT NOT NULL,
    verdict TEXT NOT NULL,
    passed_count INTEGER NOT NULL,
    failed_count INTEGER NOT NULL,
    advisory_count INTEGER NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    drift_detected INTEGER NOT NULL DEFAULT 0,
    probes_json TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    FOREIGN KEY (target_slug) REFERENCES targets(slug)
);

CREATE INDEX IF NOT EXISTS idx_scans_target ON scan_runs(target_slug, scanned_at DESC);
"""


def get_conn(db_path: Optional[Path] = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else _resolve_default_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA_SQL)
    t_cols = {r["name"] for r in conn.execute("PRAGMA table_info(targets)").fetchall()}
    if "latest_server_version" not in t_cols:
        conn.execute("ALTER TABLE targets ADD COLUMN latest_server_version TEXT DEFAULT ''")
    s_cols = {r["name"] for r in conn.execute("PRAGMA table_info(manifest_snapshots)").fetchall()}
    if "server_version" not in s_cols:
        conn.execute("ALTER TABLE manifest_snapshots ADD COLUMN server_version TEXT DEFAULT ''")
    return conn


@contextlib.contextmanager
def connect_db(db_path: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
    """Context manager that both commits transactions AND closes the SQLite handle on exit."""
    conn = get_conn(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _compute_tools_diff(prev_tools: List[Dict[str, Any]], curr_tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    prev_map = {str(t.get("name", "")): t for t in prev_tools}
    curr_map = {str(t.get("name", "")): t for t in curr_tools}
    added = sorted(set(curr_map) - set(prev_map))
    removed = sorted(set(prev_map) - set(curr_map))
    modified = sorted(
        name
        for name in (set(curr_map) & set(prev_map))
        if json.dumps(prev_map[name], sort_keys=True) != json.dumps(curr_map[name], sort_keys=True)
    )
    return {
        "added_tools": added,
        "removed_tools": removed,
        "modified_tools": modified,
        "has_drift": bool(added or removed or modified),
    }


def _auto_plain_english(
    name: str,
    transport_mode: str,
    verdict: str,
    tool_count: int,
    token_tax: int,
    findings: List[Dict[str, Any]],
    drift_detected: bool,
) -> str:
    crit_high = [f for f in findings if f["severity"] in {"CRITICAL", "HIGH"}]
    meds = [f for f in findings if f["severity"] == "MEDIUM"]
    drift_note = " ALERT: Tool schema drifted from previously pinned SHA-256 snapshot." if drift_detected else ""
    if verdict == "FAIL" or crit_high:
        codes = ", ".join(f["code"] for f in crit_high[:3])
        return (
            f"FAILED Tier-1 crash-test in {transport_mode} mode ({len(crit_high)} critical/high issue(s): {codes}). "
            f"Exposes {tool_count} tool(s) (~{token_tax:,} prompt tokens). Must remediate before enterprise deployment.{drift_note}"
        )
    if meds:
        codes = ", ".join(sorted({f["code"] for f in meds}))
        return (
            f"Passed transport, manifest, telemetry-leak, and local behavioral sandbox probes ({tool_count} tool(s), ~{token_tax:,} prompt tokens), "
            f"with {len(meds)} architecture advisory signal(s) ({codes}) requiring blast-radius or egress scoping.{drift_note}"
        )
    if "HTTP" in transport_mode and tool_count == 0:
        return (
            "Fail-Closed OAuth 2.1 / HTTP 401 Transport Gate: Server enforced mandatory HTTP 401/403 authentication on "
            f"unauthenticated Streamable-HTTP probes (0 unauthenticated tools exposed; tool-level inspection requires tenant credentials).{drift_note}"
        )
    return (
        f"Clean Tier-1 pass across transport, AutoMalTool manifest poisoning, 127.0.0.1 OTLP secret-leak, and local behavioral sandbox probes "
        f"({tool_count} tool(s), ~{token_tax:,} prompt tokens, 0 findings).{drift_note}"
    )


def record_scan_to_db(
    slug: str,
    name: str,
    package_or_url: str,
    transport_mode: str,
    receipt: AgentCertReceipt,
    results: List[ProbeResult],
    raw_tools: List[Dict[str, Any]],
    stars_or_source: str = "",
    plain_english_override: str = "",
    server_version: str = "",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Appends a scan run and (if new or changed) a manifest snapshot into SQLite registry.db."""
    now_iso = datetime.now(timezone.utc).isoformat()
    manifest_sha = receipt.subject.mcp_manifest_sha256

    m_probe = next((r for r in results if r.probe_id == "MCP-MANIFEST-02"), None)
    if m_probe and "estimated_context_tokens" in m_probe.metadata:
        token_tax = int(m_probe.metadata["estimated_context_tokens"])
    else:
        token_tax = (
            max(1, int(round(len(json.dumps(raw_tools, separators=(",", ":"))) / OFFLINE_JSON_BYTES_PER_TOKEN)))
            if raw_tools
            else 0
        )
    tool_count = len(raw_tools)

    all_findings: List[Dict[str, Any]] = []
    for r in results:
        for f in r.findings:
            d = f.model_dump()
            d["probe_id"] = r.probe_id
            all_findings.append(d)

    verdict = "PASS" if receipt.probes_summary.failed == 0 else "FAIL"
    advisory_count = sum(1 for f in all_findings if f["severity"] == "MEDIUM")

    with connect_db(db_path) as conn:
        prev_target = conn.execute("SELECT * FROM targets WHERE slug = ?", (slug,)).fetchone()
        prev_snap = conn.execute(
            "SELECT * FROM manifest_snapshots WHERE target_slug = ? ORDER BY id DESC LIMIT 1",
            (slug,),
        ).fetchone()

        drift_detected = False
        diff_obj: Dict[str, Any] = {"added_tools": [], "removed_tools": [], "modified_tools": [], "has_drift": False}

        if prev_snap is None:
            conn.execute(
                """
                INSERT INTO manifest_snapshots
                (target_slug, manifest_sha256, tool_count, estimated_context_tokens, tools_json, diff_from_prev_json, captured_at, server_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (slug, manifest_sha, tool_count, token_tax, json.dumps(raw_tools), json.dumps(diff_obj), now_iso, server_version),
            )
        elif prev_snap["manifest_sha256"] != manifest_sha:
            # Do not flag an auth-gated 0-tool -> authenticated N-tool transition as upstream schema drift!
            was_zero_auth_transition = ("HTTP" in transport_mode and int(prev_snap["tool_count"]) == 0 and tool_count > 0)
            drift_detected = not was_zero_auth_transition
            prev_tools = json.loads(prev_snap["tools_json"])
            diff_obj = _compute_tools_diff(prev_tools, raw_tools) if drift_detected else diff_obj
            conn.execute(
                """
                INSERT INTO manifest_snapshots
                (target_slug, manifest_sha256, tool_count, estimated_context_tokens, tools_json, diff_from_prev_json, captured_at, server_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (slug, manifest_sha, tool_count, token_tax, json.dumps(raw_tools), json.dumps(diff_obj), now_iso, server_version),
            )
        elif server_version and not (prev_snap["server_version"] or ""):
            conn.execute(
                "UPDATE manifest_snapshots SET server_version = ? WHERE id = ?",
                (server_version, prev_snap["id"]),
            )

        summary_text = plain_english_override or _auto_plain_english(
            name=name,
            transport_mode=transport_mode,
            verdict=verdict,
            tool_count=tool_count,
            token_tax=token_tax,
            findings=all_findings,
            drift_detected=drift_detected,
        )

        if prev_target is None:
            conn.execute(
                """
                INSERT INTO targets
                (slug, name, package_or_url, domain, transport_mode, stars_or_source, plain_english,
                 first_seen_at, last_seen_at, latest_manifest_sha256, latest_verdict, latest_tool_count, latest_token_tax, total_scans, latest_server_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    slug,
                    name,
                    package_or_url,
                    receipt.subject.domain,
                    transport_mode,
                    stars_or_source,
                    summary_text,
                    now_iso,
                    now_iso,
                    manifest_sha,
                    verdict,
                    tool_count,
                    token_tax,
                    server_version,
                ),
            )
        else:
            conn.execute(
                """
                UPDATE targets
                SET name = ?, package_or_url = ?, domain = ?, transport_mode = ?,
                    stars_or_source = COALESCE(NULLIF(?, ''), stars_or_source),
                    plain_english = ?, last_seen_at = ?, latest_manifest_sha256 = ?,
                    latest_verdict = ?, latest_tool_count = ?, latest_token_tax = ?,
                    latest_server_version = COALESCE(NULLIF(?, ''), latest_server_version),
                    total_scans = total_scans + 1
                WHERE slug = ?
                """,
                (
                    name,
                    package_or_url,
                    receipt.subject.domain,
                    transport_mode,
                    stars_or_source,
                    summary_text,
                    now_iso,
                    manifest_sha,
                    verdict,
                    tool_count,
                    token_tax,
                    server_version,
                    slug,
                ),
            )

        cur = conn.execute(
            """
            INSERT INTO scan_runs
            (target_slug, scanned_at, suite_version, verdict, passed_count, failed_count, advisory_count,
             manifest_sha256, drift_detected, probes_json, findings_json, receipt_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                slug,
                now_iso,
                receipt.probes_summary.suite_version,
                verdict,
                receipt.probes_summary.passed,
                receipt.probes_summary.failed,
                advisory_count,
                manifest_sha,
                1 if drift_detected else 0,
                json.dumps([r.model_dump() for r in results]),
                json.dumps(all_findings),
                json.dumps(receipt.model_dump()),
            ),
        )
        return {"scan_id": cur.lastrowid, "drift_detected": drift_detected, "diff": diff_obj}


def fetch_registry_payload(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads full dashboard payload (KPIs + targets + latest scan + historical timeline) from registry.db."""
    with connect_db(db_path) as conn:
        target_rows = conn.execute("SELECT * FROM targets ORDER BY latest_verdict ASC, latest_token_tax DESC").fetchall()
        total_scan_runs = conn.execute("SELECT COUNT(*) AS c FROM scan_runs").fetchone()["c"]
        total_snapshots = conn.execute("SELECT COUNT(*) AS c FROM manifest_snapshots").fetchone()["c"]

        items: List[Dict[str, Any]] = []
        fail_cnt = 0
        adv_cnt = 0
        clean_cnt = 0
        verified_tools_cnt = 0
        oauth_gated_cnt = 0
        leak_cnt = 0

        for tr in target_rows:
            slug = tr["slug"]
            latest_scan = conn.execute(
                "SELECT * FROM scan_runs WHERE target_slug = ? ORDER BY id DESC LIMIT 1",
                (slug,),
            ).fetchone()
            history_rows = conn.execute(
                "SELECT id, scanned_at, verdict, passed_count, failed_count, advisory_count, manifest_sha256, drift_detected FROM scan_runs WHERE target_slug = ? ORDER BY id DESC LIMIT 15",
                (slug,),
            ).fetchall()
            snaps = conn.execute(
                "SELECT id, manifest_sha256, tool_count, estimated_context_tokens, diff_from_prev_json, captured_at, server_version FROM manifest_snapshots WHERE target_slug = ? ORDER BY id DESC LIMIT 10",
                (slug,),
            ).fetchall()

            findings = json.loads(latest_scan["findings_json"]) if latest_scan else []
            probes = json.loads(latest_scan["probes_json"]) if latest_scan else []
            receipt = json.loads(latest_scan["receipt_json"]) if latest_scan else {}

            if any("LEAKED" in f.get("code", "") for f in findings):
                leak_cnt += 1

            is_oauth_gated = bool(
                "HTTP" in (tr["transport_mode"] or "")
                and int(tr["latest_tool_count"] or 0) == 0
                and tr["latest_verdict"] == "PASS"
            )

            if tr["latest_verdict"] == "FAIL":
                cat = "fail"
                fail_cnt += 1
            elif any(f.get("severity") in {"CRITICAL", "HIGH", "MEDIUM"} for f in findings):
                cat = "warn"
                adv_cnt += 1
            elif is_oauth_gated:
                cat = "oauth"
                clean_cnt += 1
                oauth_gated_cnt += 1
            else:
                cat = "clean"
                clean_cnt += 1
                verified_tools_cnt += 1

            items.append({
                "slug": slug,
                "name": tr["name"],
                "pkg": tr["package_or_url"],
                "domain": tr["domain"],
                "mode": tr["transport_mode"],
                "stars": tr["stars_or_source"],
                "serverVersion": tr["latest_server_version"] or "",
                "isOAuthGated": is_oauth_gated,
                "category": cat,
                "verdict": tr["latest_verdict"],
                "toolCount": tr["latest_tool_count"],
                "tokenTax": tr["latest_token_tax"],
                "manifestHash": tr["latest_manifest_sha256"],
                "plainEnglish": tr["plain_english"],
                "firstSeenAt": tr["first_seen_at"],
                "lastSeenAt": tr["last_seen_at"],
                "totalScans": tr["total_scans"],
                "findings": findings,
                "probes": probes,
                "receipt": receipt,
                "tools": (receipt.get("subject") or {}).get("tool_names") or [],
                "history": [dict(h) for h in history_rows],
                "snapshots": [
                    {**dict(s), "diff": json.loads(s["diff_from_prev_json"])}
                    for s in snaps
                ],
            })

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "db_path": "data/registry.db",
            "kpis": {
                "total_targets": len(items),
                "total_scan_runs": total_scan_runs,
                "total_snapshots": total_snapshots,
                "hard_fails": fail_cnt,
                "advisory_targets": adv_cnt,
                "clean_passes": clean_cnt,
                "verified_tool_targets": verified_tools_cnt,
                "oauth_gated_targets": oauth_gated_cnt,
                "telemetry_secret_leaks": leak_cnt,
            },
            "targets": items,
        }
