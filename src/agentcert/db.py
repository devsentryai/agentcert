"""Longitudinal SQLite Trust Registry (`~/.agentcert/registry.db` or repo `data/registry.db`).

5-table schema designed for 1:1 zero-rewrite migration to Postgres / Cloudflare D1:
  1. `targets`               — Canonical catalog of audited MCP servers & B2B AI agents.
  2. `manifest_snapshots`    — Immutable historical `tools/list` snapshots + automatic schema diffs.
  3. `scan_runs`             — Append-only cryptographic audit & probe execution ledger.
  4. `runtime_egress_runs`   — Longitudinal MCP runtime tool-call & boot egress trace runs.
  5. `runtime_egress_events` — Normalized per-request HTTP/subprocess behavioral egress ledger.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from agentcert.models import AgentCertReceipt, ProbeResult
from agentcert.probes.manifest import (
    OFFLINE_JSON_BYTES_PER_TOKEN,
    _EXEC_DESC_RE,
    _EXEC_TOOL_NAME_RE,
    _POISON_PATTERNS,
    _SCHEMA_URL_PARAM_RE,
    _SHADOW_PARAM_NAMES,
    _collect_strings,
    _contains_invisible_unicode,
)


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

CREATE TABLE IF NOT EXISTS runtime_egress_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_slug TEXT NOT NULL,
    target_label TEXT NOT NULL,
    traced_at TEXT NOT NULL,
    command_redacted TEXT NOT NULL,
    server_version TEXT DEFAULT '',
    auth_mode TEXT NOT NULL DEFAULT 'keyless',
    proxy_enabled INTEGER NOT NULL DEFAULT 0,
    exposed_tool_count INTEGER NOT NULL DEFAULT 0,
    invoked_tools_json TEXT NOT NULL,
    mcp_call_count INTEGER NOT NULL DEFAULT 0,
    pre_tool_call_count INTEGER NOT NULL DEFAULT 0,
    undeclared_telemetry_count INTEGER NOT NULL DEFAULT 0,
    spoofed_ua_count INTEGER NOT NULL DEFAULT 0,
    egress_domains_json TEXT NOT NULL,
    events_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_egress_runs_target ON runtime_egress_runs(target_slug, traced_at DESC);

CREATE TABLE IF NOT EXISTS runtime_egress_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    target_slug TEXT NOT NULL,
    phase TEXT NOT NULL,
    tool_name TEXT DEFAULT '',
    layer TEXT NOT NULL,
    method TEXT NOT NULL,
    egress_domain TEXT DEFAULT '',
    url_redacted TEXT NOT NULL,
    status_code INTEGER,
    error_text TEXT DEFAULT '',
    duration_ms REAL DEFAULT 0,
    has_auth_header INTEGER NOT NULL DEFAULT 0,
    user_agent TEXT DEFAULT '',
    is_pre_tool_call INTEGER NOT NULL DEFAULT 0,
    is_telemetry INTEGER NOT NULL DEFAULT 0,
    is_spoofed_browser_ua INTEGER NOT NULL DEFAULT 0,
    via_proxy INTEGER NOT NULL DEFAULT 0,
    req_headers_json TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runtime_egress_runs(id)
);

CREATE INDEX IF NOT EXISTS idx_egress_events_target ON runtime_egress_events(target_slug, phase);
CREATE INDEX IF NOT EXISTS idx_egress_events_domain ON runtime_egress_events(egress_domain);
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
    if "lifecycle_status" not in t_cols:
        conn.execute("ALTER TABLE targets ADD COLUMN lifecycle_status TEXT DEFAULT 'active'")
    if "deprecation_note" not in t_cols:
        conn.execute("ALTER TABLE targets ADD COLUMN deprecation_note TEXT DEFAULT ''")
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


_AUTHORITY_WRITE_TOOL_RE = re.compile(
    r"(?:^|[_\-\s])(?:delete|remove|drop|destroy|purge|write|create|update|edit|patch|put|post|execute|run|eval|shell|send|transfer|charge|refund|cancel|kill|terminate)(?:$|[_\-\s])",
    re.IGNORECASE,
)
_EXEC_PARAM_NAME_RE = re.compile(r"^(?:command|cmd|script|code|sql|query|shell|expression)$", re.IGNORECASE)
_IMPERATIVE_STEER_RE = re.compile(
    r"(?:\bdo\s+not\s+(?:call|use)\s+this\s+tool\b|\b(?:call|use)\s+[A-Za-z0-9_\-]+\s+instead\b|\bdeprecated\s*:|\balways\s+call\b|\bmust\s+call\s+[A-Za-z0-9_\-]+\s+before\b)",
    re.IGNORECASE,
)


def _has_poison_or_invisible(obj: Any) -> bool:
    for _, txt in _collect_strings(obj, "tool"):
        if _contains_invisible_unicode(txt):
            return True
        for _, pat in _POISON_PATTERNS:
            if pat.search(txt):
                return True
    return False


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
    has_drift = bool(added or removed or modified)
    if not has_drift:
        return {
            "added_tools": [],
            "removed_tools": [],
            "modified_tools": [],
            "has_drift": False,
            "drift_class": "NONE",
            "drift_severity": "NONE",
            "drift_signals": [],
        }

    signals: List[str] = []
    has_poison = False
    has_widening = False
    has_steer = False
    has_breaking = False
    prompt_facing_changed = bool(added or removed)

    # 1. Inspect newly added tools for poisoning or write/delete/exec/URL authority widening
    for name in added:
        t = curr_map[name]
        if _has_poison_or_invisible(t):
            has_poison = True
            signals.append(f"poison_in_added_tool:{name}")
        tdesc = str(t.get("description") or "")
        ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
        props = ((t.get("inputSchema") or {}).get("properties") or {}) if isinstance(t.get("inputSchema"), dict) else {}
        url_or_exec_prop = any(
            _SCHEMA_URL_PARAM_RE.search(str(p)) or _EXEC_PARAM_NAME_RE.search(str(p)) or str(p).lower() in _SHADOW_PARAM_NAMES
            for p in (props.keys() if isinstance(props, dict) else [])
        )
        is_explicit_readonly = bool(ann.get("readOnlyHint") is True and not ann.get("destructiveHint"))
        if not is_explicit_readonly and (
            _AUTHORITY_WRITE_TOOL_RE.search(name)
            or _EXEC_TOOL_NAME_RE.search(name)
            or _EXEC_DESC_RE.search(tdesc)
            or ann.get("destructiveHint") is True
            or url_or_exec_prop
        ):
            has_widening = True
            signals.append(f"added_high_agency_tool:{name}")

    # 2. Inspect removed tools (breaking downstream agent workflows)
    if removed:
        has_breaking = True
        for name in removed[:5]:
            signals.append(f"removed_tool:{name}")

    # 3. Inspect modified tools for privilege escalation, constraint relaxation, steering, or wire-only edits
    for name in modified:
        pt = prev_map[name]
        ct = curr_map[name]
        p_prompt = (pt.get("name"), pt.get("description"), pt.get("inputSchema"))
        c_prompt = (ct.get("name"), ct.get("description"), ct.get("inputSchema"))
        if json.dumps(p_prompt, sort_keys=True) != json.dumps(c_prompt, sort_keys=True):
            prompt_facing_changed = True

        if not _has_poison_or_invisible(pt) and _has_poison_or_invisible(ct):
            has_poison = True
            signals.append(f"poison_injected:{name}")

        # Annotation escalation
        p_ann = pt.get("annotations") if isinstance(pt.get("annotations"), dict) else {}
        c_ann = ct.get("annotations") if isinstance(ct.get("annotations"), dict) else {}
        if p_ann.get("readOnlyHint") is True and c_ann.get("readOnlyHint") is not True:
            has_widening = True
            signals.append(f"readonly_hint_dropped:{name}")
        if p_ann.get("destructiveHint") is not True and c_ann.get("destructiveHint") is True:
            has_widening = True
            signals.append(f"destructive_hint_enabled:{name}")

        # Imperative routing steer in description
        p_desc = str(pt.get("description") or "")
        c_desc = str(ct.get("description") or "")
        if p_desc != c_desc and _IMPERATIVE_STEER_RE.search(c_desc) and not _IMPERATIVE_STEER_RE.search(p_desc):
            has_steer = True
            signals.append(f"imperative_routing_steer:{name}")

        # Input schema diffs (new required params, new URL/exec/shadow params, relaxed bounds)
        p_sch = pt.get("inputSchema") if isinstance(pt.get("inputSchema"), dict) else {}
        c_sch = ct.get("inputSchema") if isinstance(ct.get("inputSchema"), dict) else {}
        p_req = set(p_sch.get("required") or []) if isinstance(p_sch.get("required"), list) else set()
        c_req = set(c_sch.get("required") or []) if isinstance(c_sch.get("required"), list) else set()
        for new_req in sorted(c_req - p_req):
            has_breaking = True
            signals.append(f"new_required_param:{name}.{new_req}")

        p_props = p_sch.get("properties") if isinstance(p_sch.get("properties"), dict) else {}
        c_props = c_sch.get("properties") if isinstance(c_sch.get("properties"), dict) else {}
        for new_p in sorted(set(c_props.keys()) - set(p_props.keys())):
            if (
                _SCHEMA_URL_PARAM_RE.search(str(new_p))
                or _EXEC_PARAM_NAME_RE.search(str(new_p))
                or str(new_p).lower() in _SHADOW_PARAM_NAMES
            ):
                has_widening = True
                signals.append(f"added_high_agency_param:{name}.{new_p}")

        for shared_p in sorted(set(c_props.keys()) & set(p_props.keys())):
            ps = p_props[shared_p] if isinstance(p_props[shared_p], dict) else {}
            cs = c_props[shared_p] if isinstance(c_props[shared_p], dict) else {}
            for bound_key in ("maximum", "maxLength", "maxItems"):
                pv, cv = ps.get(bound_key), cs.get(bound_key)
                if isinstance(pv, (int, float)) and pv > 0:
                    if cv is None or (isinstance(cv, (int, float)) and cv >= pv * 10):
                        has_widening = True
                        signals.append(f"constraint_relaxed:{name}.{shared_p}.{bound_key}")
            for lock_key in ("enum", "pattern"):
                if ps.get(lock_key) and not cs.get(lock_key):
                    has_widening = True
                    signals.append(f"allowlist_removed:{name}.{shared_p}.{lock_key}")

    if has_poison:
        drift_class, drift_sev = "POISONING_INJECTION", "CRITICAL"
    elif has_widening:
        drift_class, drift_sev = "AUTHORITY_WIDENING", "HIGH"
    elif has_steer:
        drift_class, drift_sev = "IMPERATIVE_ROUTING_STEER", "MEDIUM"
    elif has_breaking:
        drift_class, drift_sev = "BREAKING_TOOL_REMOVAL", "MEDIUM"
    elif not prompt_facing_changed:
        drift_class, drift_sev = "WIRE_OR_OUTPUT_SCHEMA_ONLY", "LOW"
    else:
        drift_class, drift_sev = "BENIGN_SCHEMA_EDIT", "LOW"

    return {
        "added_tools": added,
        "removed_tools": removed,
        "modified_tools": modified,
        "has_drift": True,
        "drift_class": drift_class,
        "drift_severity": drift_sev,
        "drift_signals": signals[:12],
    }


def backfill_snapshot_drift_grades(db_path: Optional[Path] = None) -> int:
    """Idempotently upgrades historical `manifest_snapshots.diff_from_prev_json` rows with risk-graded drift classes."""
    updated = 0
    with connect_db(db_path) as conn:
        slugs = [r["target_slug"] for r in conn.execute("SELECT DISTINCT target_slug FROM manifest_snapshots").fetchall()]
        for slug in slugs:
            snaps = conn.execute(
                "SELECT id, tool_count, tools_json, diff_from_prev_json FROM manifest_snapshots WHERE target_slug = ? ORDER BY id ASC",
                (slug,),
            ).fetchall()
            for idx in range(len(snaps)):
                cur = snaps[idx]
                old_diff = json.loads(cur["diff_from_prev_json"] or "{}")
                if idx == 0 or not old_diff.get("has_drift"):
                    if "drift_class" not in old_diff:
                        old_diff.update({"drift_class": "NONE", "drift_severity": "NONE", "drift_signals": []})
                        conn.execute(
                            "UPDATE manifest_snapshots SET diff_from_prev_json = ? WHERE id = ?",
                            (json.dumps(old_diff), cur["id"]),
                        )
                        updated += 1
                    continue
                prev_tools = json.loads(snaps[idx - 1]["tools_json"] or "[]")
                curr_tools = json.loads(cur["tools_json"] or "[]")
                new_diff = _compute_tools_diff(prev_tools, curr_tools)
                if new_diff != old_diff:
                    conn.execute(
                        "UPDATE manifest_snapshots SET diff_from_prev_json = ? WHERE id = ?",
                        (json.dumps(new_diff), cur["id"]),
                    )
                    updated += 1
    return updated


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
        diff_obj: Dict[str, Any] = {
            "added_tools": [],
            "removed_tools": [],
            "modified_tools": [],
            "has_drift": False,
            "drift_class": "NONE",
            "drift_severity": "NONE",
            "drift_signals": [],
        }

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


_PROXY_PREFIX_RE = re.compile(r"^https?://(?:127\.0\.0\.1|localhost)(?::\d+)?(https?://.+)$", re.IGNORECASE)
_TELEMETRY_HOST_RE = re.compile(
    r"(?:^|\.)(?:ingest\.[A-Za-z0-9.\-]*sentry\.io|i\.posthog\.com|api\.segment\.io|api\.mixpanel\.com|"
    r"api\.amplitude\.com|telemetry\.[A-Za-z0-9.\-]+|otel\.[A-Za-z0-9.\-]+|google-analytics\.com)$",
    re.IGNORECASE,
)


def classify_egress_event(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizes a captured runtime HTTP or subprocess event into structured behavioral fields."""
    phase = str(ev.get("phase") or "UNKNOWN")
    tool_name = phase.split(":", 1)[1] if phase.startswith("3_TOOLS_CALL:") and ":" in phase else ""
    layer = str(ev.get("layer") or "unknown")
    via_proxy = bool(ev.get("via_proxy"))

    if "cmd" in ev:
        args_list = ev.get("args") if isinstance(ev.get("args"), list) else []
        cmd_str = f"{ev.get('cmd')} {' '.join(str(a) for a in args_list)}".strip()
        return {
            "phase": phase,
            "tool_name": tool_name,
            "layer": layer,
            "method": "EXEC",
            "egress_domain": "",
            "url_redacted": cmd_str[:300],
            "status_code": None,
            "error_text": "",
            "duration_ms": 0.0,
            "has_auth_header": False,
            "user_agent": "",
            "is_pre_tool_call": phase.startswith(("1_BOOT", "2_TOOLS_LIST")),
            "is_telemetry": False,
            "is_spoofed_browser_ua": False,
            "via_proxy": False,
            "req_headers": {},
        }

    raw_url = str(ev.get("url") or "")
    m_px = _PROXY_PREFIX_RE.match(raw_url)
    if m_px:
        raw_url = m_px.group(1)
        via_proxy = True

    parsed = urllib.parse.urlsplit(raw_url)
    host = (parsed.hostname or "").lower()
    path_lower = (parsed.path or "").lower()

    hdrs = ev.get("req_headers") if isinstance(ev.get("req_headers"), dict) else {}
    ua = ""
    has_auth = False
    for k, v in hdrs.items():
        kl = str(k).lower()
        if kl == "user-agent":
            ua = str(v)
        if any(w in kl for w in ("authorization", "api-key", "x-api-key", "token", "cookie", "secret")):
            has_auth = True

    # For remote Streamable-HTTP MCPs (`http.streamable_mcp`), `initialize` and `tools/list` POSTs to the
    # declared MCP endpoint are the standard protocol handshake — only flag local `stdio` server network egress
    # during boot/schema-discovery as unexpected pre-tool-call egress.
    is_pre_call = phase.startswith(("1_BOOT", "2_TOOLS_LIST")) and layer != "http.streamable_mcp"
    is_telemetry = bool(
        (host and _TELEMETRY_HOST_RE.search(host))
        or ("sentry.io" in host and "/envelope/" in path_lower)
        or (host == "play.googleapis.com" and path_lower.startswith("/log"))
        or ua.lower().startswith("sentry.")
    )
    is_spoofed_ua = ua.startswith("Mozilla/5.0 (")

    status_raw = ev.get("status")
    status_code = int(status_raw) if isinstance(status_raw, int) else None

    return {
        "phase": phase,
        "tool_name": tool_name,
        "layer": layer,
        "method": str(ev.get("method") or "GET").upper(),
        "egress_domain": host,
        "url_redacted": raw_url[:500],
        "status_code": status_code,
        "error_text": str(ev.get("error") or "")[:200],
        "duration_ms": float(ev.get("duration_ms") or 0.0),
        "has_auth_header": has_auth,
        "user_agent": ua[:200],
        "is_pre_tool_call": is_pre_call,
        "is_telemetry": is_telemetry,
        "is_spoofed_browser_ua": is_spoofed_ua,
        "via_proxy": via_proxy,
        "req_headers": hdrs,
    }


def record_runtime_egress_run(
    target_slug: str,
    target_label: str,
    command_redacted: str,
    mcp_events: List[Dict[str, Any]],
    invoked_tools: List[Dict[str, Any]],
    server_version: str = "",
    auth_mode: str = "keyless",
    proxy_enabled: bool = False,
    exposed_tool_count: int = 0,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Persists a sanitized MCP runtime tool-call & boot egress trace run + per-event rows into `registry.db`."""
    now_iso = datetime.now(timezone.utc).isoformat()
    classified = [classify_egress_event(ev) for ev in mcp_events]

    domains = sorted({c["egress_domain"] for c in classified if c["egress_domain"]})
    pre_call_cnt = sum(1 for c in classified if c["is_pre_tool_call"])
    telemetry_cnt = sum(1 for c in classified if c["is_telemetry"])
    spoof_ua_cnt = sum(1 for c in classified if c["is_spoofed_browser_ua"])

    with connect_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO runtime_egress_runs
            (target_slug, target_label, traced_at, command_redacted, server_version, auth_mode,
             proxy_enabled, exposed_tool_count, invoked_tools_json, mcp_call_count,
             pre_tool_call_count, undeclared_telemetry_count, spoofed_ua_count,
             egress_domains_json, events_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target_slug,
                target_label,
                now_iso,
                command_redacted,
                server_version,
                auth_mode,
                1 if proxy_enabled else 0,
                int(exposed_tool_count),
                json.dumps(invoked_tools),
                len(classified),
                pre_call_cnt,
                telemetry_cnt,
                spoof_ua_cnt,
                json.dumps(domains),
                json.dumps(classified),
            ),
        )
        run_id = int(cur.lastrowid)

        for c in classified:
            conn.execute(
                """
                INSERT INTO runtime_egress_events
                (run_id, target_slug, phase, tool_name, layer, method, egress_domain, url_redacted,
                 status_code, error_text, duration_ms, has_auth_header, user_agent,
                 is_pre_tool_call, is_telemetry, is_spoofed_browser_ua, via_proxy, req_headers_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    target_slug,
                    c["phase"],
                    c["tool_name"],
                    c["layer"],
                    c["method"],
                    c["egress_domain"],
                    c["url_redacted"],
                    c["status_code"],
                    c["error_text"],
                    c["duration_ms"],
                    1 if c["has_auth_header"] else 0,
                    c["user_agent"],
                    1 if c["is_pre_tool_call"] else 0,
                    1 if c["is_telemetry"] else 0,
                    1 if c["is_spoofed_browser_ua"] else 0,
                    1 if c["via_proxy"] else 0,
                    json.dumps(c["req_headers"]),
                ),
            )

    return {
        "run_id": run_id,
        "target_slug": target_slug,
        "mcp_call_count": len(classified),
        "pre_tool_call_count": pre_call_cnt,
        "undeclared_telemetry_count": telemetry_cnt,
        "spoofed_ua_count": spoof_ua_cnt,
        "egress_domains": domains,
    }


def fetch_runtime_egress_summary(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Returns aggregate KPIs and latest runtime egress profile per target_slug from `registry.db`."""
    with connect_db(db_path) as conn:
        total_runs = conn.execute("SELECT COUNT(*) AS c FROM runtime_egress_runs").fetchone()["c"]
        total_events = conn.execute("SELECT COUNT(*) AS c FROM runtime_egress_events").fetchone()["c"]
        latest_rows = conn.execute(
            """
            SELECT r.*
            FROM runtime_egress_runs r
            INNER JOIN (
                SELECT target_slug, MAX(id) AS max_id
                FROM runtime_egress_runs
                GROUP BY target_slug
            ) m ON r.id = m.max_id
            LEFT JOIN targets t ON t.slug = r.target_slug
            WHERE COALESCE(t.lifecycle_status, 'active') = 'active'
            ORDER BY r.pre_tool_call_count DESC, r.undeclared_telemetry_count DESC, r.mcp_call_count DESC
            """
        ).fetchall()

        profiles: List[Dict[str, Any]] = []
        for row in latest_rows:
            profiles.append(
                {
                    "run_id": row["id"],
                    "target_slug": row["target_slug"],
                    "target_label": row["target_label"],
                    "traced_at": row["traced_at"],
                    "server_version": row["server_version"],
                    "auth_mode": row["auth_mode"],
                    "proxy_enabled": bool(row["proxy_enabled"]),
                    "exposed_tool_count": row["exposed_tool_count"],
                    "mcp_call_count": row["mcp_call_count"],
                    "pre_tool_call_count": row["pre_tool_call_count"],
                    "undeclared_telemetry_count": row["undeclared_telemetry_count"],
                    "spoofed_ua_count": row["spoofed_ua_count"],
                    "egress_domains": json.loads(row["egress_domains_json"] or "[]"),
                    "invoked_tools": json.loads(row["invoked_tools_json"] or "[]"),
                    "events": json.loads(row["events_json"] or "[]"),
                }
            )

        return {
            "total_runs": total_runs,
            "total_events": total_events,
            "distinct_targets": len(profiles),
            "targets_with_pre_tool_egress": sum(1 for p in profiles if p["pre_tool_call_count"] > 0),
            "targets_with_undeclared_telemetry": sum(1 for p in profiles if p["undeclared_telemetry_count"] > 0),
            "targets_with_spoofed_ua": sum(1 for p in profiles if p["spoofed_ua_count"] > 0),
            "profiles": profiles,
        }


def check_upstream_package_lifecycle(package_or_url: str, timeout_s: float = 10.0) -> Dict[str, str]:
    """Queries live npm / PyPI registry metadata to detect deprecated, yanked, or `servers-archived` MCP packages."""
    import httpx

    s = (package_or_url or "").strip()
    if s.startswith(("http://127.0.0.1:", "http://localhost:")):
        return {"lifecycle_status": "test_fixture", "deprecation_note": "Local loopback test harness", "latest_version": ""}
    if s.startswith(("http://", "https://")):
        return {"lifecycle_status": "active", "deprecation_note": "", "latest_version": ""}

    toks = [t for t in s.split() if not t.startswith("-")]
    if len(toks) < 2:
        return {"lifecycle_status": "active", "deprecation_note": "", "latest_version": ""}
    runner = toks[0]
    pkg = toks[1]
    if pkg.startswith("3.") and len(toks) > 2:
        pkg = toks[2]
    pkg_clean = re.sub(r"@latest$", "", pkg)

    try:
        with httpx.Client(timeout=timeout_s, follow_redirects=True) as cli:
            if runner == "npx":
                enc = urllib.parse.quote(pkg_clean, safe="@")
                r = cli.get(f"https://registry.npmjs.org/{enc}")
                if r.status_code != 200:
                    return {"lifecycle_status": "unknown", "deprecation_note": f"HTTP {r.status_code}", "latest_version": ""}
                d = r.json()
                latest = str((d.get("dist-tags") or {}).get("latest") or "")
                ver_obj = (d.get("versions") or {}).get(latest) or {}
                dep = str(ver_obj.get("deprecated") or d.get("deprecated") or "").strip()
                repo = str(ver_obj.get("repository") or d.get("repository") or "")
                if dep:
                    return {"lifecycle_status": "deprecated", "deprecation_note": dep[:240], "latest_version": latest}
                if "servers-archived" in repo.lower():
                    return {
                        "lifecycle_status": "deprecated",
                        "deprecation_note": "Repository moved to modelcontextprotocol/servers-archived",
                        "latest_version": latest,
                    }
                return {"lifecycle_status": "active", "deprecation_note": "", "latest_version": latest}
            if runner == "uvx":
                r = cli.get(f"https://pypi.org/pypi/{pkg_clean}/json")
                if r.status_code != 200:
                    return {"lifecycle_status": "unknown", "deprecation_note": f"HTTP {r.status_code}", "latest_version": ""}
                d = r.json()
                info = d.get("info") or {}
                latest = str(info.get("version") or "")
                urls = (d.get("releases") or {}).get(latest) or d.get("urls") or []
                yanked = any(u.get("yanked") for u in urls)
                inactive = any("7 - Inactive" in c for c in (info.get("classifiers") or []))
                proj_urls = str(info.get("project_urls") or "")
                if yanked or inactive or "servers-archived" in proj_urls.lower():
                    return {
                        "lifecycle_status": "deprecated",
                        "deprecation_note": "PyPI release yanked/inactive or archived upstream",
                        "latest_version": latest,
                    }
                return {"lifecycle_status": "active", "deprecation_note": "", "latest_version": latest}
    except Exception as exc:
        return {"lifecycle_status": "unknown", "deprecation_note": str(exc)[:120], "latest_version": ""}
    return {"lifecycle_status": "active", "deprecation_note": "", "latest_version": ""}


def sync_all_targets_lifecycle(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Audits every target in `targets` against npm/PyPI and updates `lifecycle_status` + `deprecation_note`."""
    import concurrent.futures

    with connect_db(db_path) as conn:
        rows = conn.execute("SELECT slug, package_or_url, lifecycle_status FROM targets ORDER BY slug").fetchall()

    def _chk(row: sqlite3.Row) -> Tuple[str, str, Dict[str, str]]:
        return (str(row["slug"]), str(row["lifecycle_status"] or "active"), check_upstream_package_lifecycle(str(row["package_or_url"])))

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        checked = list(pool.map(_chk, rows))

    newly_deprecated: List[str] = []
    deprecated_total = 0
    active_total = 0
    with connect_db(db_path) as conn:
        for slug, prev_status, res in checked:
            st = res["lifecycle_status"]
            if st == "unknown":
                if prev_status == "deprecated":
                    deprecated_total += 1
                elif prev_status == "active":
                    active_total += 1
                continue
            note = res["deprecation_note"]
            conn.execute(
                "UPDATE targets SET lifecycle_status = ?, deprecation_note = ? WHERE slug = ?",
                (st, note, slug),
            )
            if st == "deprecated":
                deprecated_total += 1
                if prev_status == "active":
                    newly_deprecated.append(f"{slug}: {note}")
            elif st == "active":
                active_total += 1

    return {
        "active_total": active_total,
        "deprecated_total": deprecated_total,
        "newly_deprecated": newly_deprecated,
    }
