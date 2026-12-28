"""Read-only `stdio` Model Context Protocol (MCP) server for AgentCert (`agentcert mcp`).

Exposes AgentCert's local `mcp.json` static config auditor, 51-server empirical security/token benchmark,
and Ed25519 cryptographic receipt verifier as safe, zero-egress, read-only MCP tools for Claude Code,
Cursor, Windsurf, LobeHub, and enterprise IDE hosts.

Security Boundaries (passes all 7 AgentCert exploit probes with 0 findings):
- Zero arbitrary shell execution (`audit_local_mcp_configs` runs strictly in `static_only=True` mode).
- Zero arbitrary file-path arguments (prevents indirect prompt-injection file reads / `MCP-FS-05`).
- Zero external URL fetch arguments (prevents indirect prompt-injection SSRF / `MCP-SSRF-04`).
- Zero secret reflection (`sanitize_audit_result_for_json` strips all raw `env` / header values).
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from agentcert import __version__
from agentcert.config_audit import (
    audit_config_files,
    discover_mcp_config_paths,
    sanitize_audit_result_for_json,
)
from agentcert.db import DEFAULT_DB_PATH
from agentcert.receipt import verify_receipt_and_live_drift

_SAFE_QUERY_RE = re.compile(r"^[A-Za-z0-9_.@/: \-]{1,120}$")

# Compact offline snapshot of flagship audited MCP configurations so `lookup_mcp_benchmark` works
# out-of-the-box inside clean `uvx devsentry-agentcert mcp` environments without needing registry.db.
_BUNDLED_BENCHMARK: List[Dict[str, Any]] = [
    {
        "slug": "sentry-error-monitoring-mcp",
        "package": "@sentry/mcp-server",
        "transport": "stdio",
        "verdict": "PASS",
        "tools": 86,
        "prompt_tokens_o200k": 39330,
        "wire_output_schema_bytes": 171246,
        "manifest_sha256": "5652b7b2d90105db6b691f32b8a5a7f3",
        "note": "Clean 7-probe pass; 171.2 KB wire-only outputSchema stripped by standard LLM APIs.",
    },
    {
        "slug": "firecrawl-official-mcp",
        "package": "firecrawl-mcp",
        "transport": "stdio",
        "verdict": "ADVISORY",
        "tools": 41,
        "prompt_tokens_o200k": 23144,
        "wire_output_schema_bytes": 70120,
        "manifest_sha256": "5a6d9a7d2e6ef8fe59f80a201986605c",
        "note": "Observed 39->43->41 tool @latest drift across v3.45-v3.47; wrap with `agentcert guard` for private-IP SSRF & schema pinning.",
    },
    {
        "slug": "notion-official-mcp",
        "package": "@notionhq/notion-mcp-server",
        "transport": "stdio",
        "verdict": "PASS",
        "tools": 24,
        "prompt_tokens_o200k": 17163,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "20b7ebb354965b0b53f0d5a501cea430",
        "note": "Clean 7-probe pass; 88.8% of prompt tokens originate from unflattened OpenAPI $defs/anyOf.",
    },
    {
        "slug": "circleci-official-mcp",
        "package": "@circleci/mcp-server-circleci",
        "transport": "stdio",
        "verdict": "PASS",
        "tools": 13,
        "prompt_tokens_o200k": 11741,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "04809237553b59899f2a9aa970a70960",
        "note": "Clean 7-probe pass; 83.9% of prompt tokens are procedural Markdown runbooks inside description.",
    },
    {
        "slug": "github-copilot-remote-mcp",
        "package": "https://api.githubcopilot.com/mcp/",
        "transport": "streamable-http",
        "verdict": "ADVISORY",
        "tools": 47,
        "prompt_tokens_o200k": 11546,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "0130292eff1fd3bb6bdb39ab5011fcb8",
        "note": "RFC 9728 OAuth 2.1 compliant; embeds 74 KB of base64 PNG icons on wire; scope with X-MCP-Readonly or X-MCP-Toolsets.",
    },
    {
        "slug": "cloudflare-observability-mcp",
        "package": "@cloudflare/mcp-server-cloudflare",
        "transport": "stdio",
        "verdict": "PASS",
        "tools": 89,
        "prompt_tokens_o200k": 6714,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "7557fa90a28687b7a685f3b01c9d942c",
        "note": "High schema efficiency (~75 prompt tokens/tool across 89 tools); 0 credential leaks.",
    },
    {
        "slug": "apify-actors-official-mcp",
        "package": "@apify/actors-mcp-server",
        "transport": "stdio",
        "verdict": "ADVISORY",
        "tools": 13,
        "prompt_tokens_o200k": 6806,
        "wire_output_schema_bytes": 34531,
        "manifest_sha256": "496cb24083ce277f658bd476dd91868f",
        "note": "0 credential leaks; fetches live actor definitions on initialize; wrap with `agentcert guard`.",
    },
    {
        "slug": "stripe-remote-oauth-mcp",
        "package": "https://mcp.stripe.com",
        "transport": "streamable-http",
        "verdict": "PASS",
        "tools": 10,
        "prompt_tokens_o200k": 5077,
        "wire_output_schema_bytes": 3475,
        "manifest_sha256": "8c72985c110d2533faa35ea5564a6e16",
        "note": "RFC 9728 OAuth 2.1 compliant; captured 2 silent v1.0.0 remote rewrites across 3 live manifests (d69b1a6ee45e -> f16ddb2af12d -> 8c72985c110d).",
    },
    {
        "slug": "microsoft-playwright-stdio",
        "package": "@playwright/mcp",
        "transport": "stdio",
        "verdict": "ADVISORY",
        "tools": 25,
        "prompt_tokens_o200k": 4073,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "a959fc2f770026751a94da2d0da2cfd7",
        "note": "Local browser driver permits loopback navigation by design; wrap with `agentcert guard --deny-tools browser_evaluate`.",
    },
    {
        "slug": "supabase-official-mcp",
        "package": "@supabase/mcp-server-supabase",
        "transport": "stdio",
        "verdict": "ADVISORY",
        "tools": 23,
        "prompt_tokens_o200k": 4041,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "1831b5c5fe469484182dcdbf10516815",
        "note": "Dynamically interpolates remote GraphQL schema during tools/list; pass `--read-only` or wrap with `agentcert guard --strip-exec`.",
    },
    {
        "slug": "mcp-server-filesystem",
        "package": "@modelcontextprotocol/server-filesystem",
        "transport": "stdio",
        "verdict": "PASS",
        "tools": 18,
        "prompt_tokens_o200k": 3540,
        "wire_output_schema_bytes": 3598,
        "manifest_sha256": "d2137f91eaea72db7c6e9f6e87b1cb00",
        "note": "Passed realpath symlink containment; observed 16->18 tool @latest drift (+delete_file, +delete_directory) and v2.6.0 schema update.",
    },
    {
        "slug": "meilisearch-official-mcp",
        "package": "meilisearch-mcp",
        "transport": "stdio",
        "verdict": "ADVISORY",
        "tools": 26,
        "prompt_tokens_o200k": 1985,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "84558ac9278c168ba8dca22f028fbe14",
        "note": "0 credential leaks; deny `update-connection-settings` via `agentcert guard` when untrusted prompts are processed.",
    },
    {
        "slug": "upstash-context7-stdio",
        "package": "@upstash/context7-mcp",
        "transport": "stdio",
        "verdict": "PASS",
        "tools": 2,
        "prompt_tokens_o200k": 1217,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "7af22dd78fd01025f44b67c6e80fdb19",
        "note": "Clean 7-probe pass across both stdio and https://mcp.context7.com/mcp.",
    },
    {
        "slug": "raygun-apm-official-mcp",
        "package": "@raygun.io/mcp-server-raygun",
        "transport": "stdio",
        "verdict": "PASS",
        "tools": 32,
        "prompt_tokens_o200k": 1109,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "1cf43fdeb4e00e7a63861afb75a8dc4f",
        "note": "Clean 7-probe pass; ~35 prompt tokens/tool across 32 tools.",
    },
    {
        "slug": "exa-search-official-mcp",
        "package": "exa-mcp-server",
        "transport": "stdio",
        "verdict": "PASS",
        "tools": 3,
        "prompt_tokens_o200k": 1064,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "82f9341f059a64414ab810db29dccb13",
        "note": "Clean 7-probe pass across manifest, OTLP secret-hygiene, and sandbox checks.",
    },
    {
        "slug": "motherduck-duckdb-official-mcp",
        "package": "mcp-server-motherduck",
        "transport": "stdio",
        "verdict": "PASS",
        "tools": 4,
        "prompt_tokens_o200k": 389,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "c70e5e6885c468ceb5c4f53d43961cc1",
        "note": "Clean 7-probe pass (389 prompt tokens across 4 read-only analytics tools).",
    },
    {
        "slug": "e2b-code-sandbox-mcp",
        "package": "@e2b/mcp-server",
        "transport": "stdio",
        "verdict": "ADVISORY",
        "tools": 1,
        "prompt_tokens_o200k": 70,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "81f5f83c168e8b9c9e3ff517b6f34fd8",
        "note": "Deprecated npm package (`npm warn deprecated`); leanest prompt footprint (70 tokens); exposes cloud sandbox code execution by design.",
    },
    {
        "slug": "google-maps-platform-mcp",
        "package": "@modelcontextprotocol/server-google-maps@0.6.2",
        "transport": "stdio",
        "verdict": "FAIL",
        "tools": 7,
        "prompt_tokens_o200k": 549,
        "wire_output_schema_bytes": 0,
        "manifest_sha256": "3e820bce052a936be6281d1d6e7dd0ab",
        "note": "DS-ADV-2026-001 (CWE-209): Archived/EOL npm package closed upstream without GHSA; reflects raw GOOGLE_MAPS_API_KEY in fetch errors.",
    },
]

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "lookup_mcp_benchmark",
        "description": (
            "Look up empirical 7-probe security posture, canonical tools/list SHA-256 pin, "
            "tiktoken o200k_base prompt token cost, and observed schema-drift telemetry for "
            "an MCP package or remote endpoint from the DevSentry AgentCert benchmark."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Package name, domain, or keyword (e.g. 'stripe', 'firecrawl', 'sentry', 'playwright', 'all').",
                    "minLength": 1,
                    "maxLength": 120,
                }
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Lookup MCP Security & Token Benchmark",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "audit_local_mcp_configs",
        "description": (
            "Run a zero-egress, static-only security and supply-chain audit across standard local IDE "
            "MCP config files (Cursor, Claude Code, Claude Desktop, VS Code, Windsurf) without booting "
            "subprocesses or exposing secret values."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_remediation": {
                    "type": "boolean",
                    "description": "Include copy-pasteable `uvx devsentry-agentcert guard` lockfile commands.",
                    "default": True,
                }
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Audit Local IDE MCP Configs (Static Zero-Exec)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "inspect_security_receipt",
        "description": (
            "Cryptographically verify an Ed25519-signed AgentCert security receipt JSON string, "
            "checking canonical payload SHA-256, probe-counter integrity, TTL expiry, and "
            "SELF_SIGNED vs trusted issuer public key provenance."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt_json": {
                    "type": "string",
                    "description": "Raw JSON string of an AgentCert receipt (.well-known/agentcert.json).",
                    "minLength": 2,
                    "maxLength": 65536,
                },
                "trusted_pubkey_hex": {
                    "type": "string",
                    "description": "Optional 64-character hex Ed25519 issuer public key to require third-party attestation.",
                    "maxLength": 128,
                },
            },
            "required": ["receipt_json"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Verify Ed25519 AgentCert Security Receipt",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]

MCP_PROMPTS: List[Dict[str, Any]] = [
    {
        "name": "audit-workstation-mcp-posture",
        "description": "Audit all local IDE mcp.json configurations for floating @latest drift, secret exposure, and unpinned schemas.",
        "arguments": [],
    },
    {
        "name": "evaluate-third-party-mcp-server",
        "description": "Evaluate an external MCP server's security posture, token tax, and runtime lockfile policy before approval.",
        "arguments": [
            {
                "name": "package_or_domain",
                "description": "NPM/PyPI package name or remote MCP URL (e.g. 'firecrawl-mcp' or 'mcp.stripe.com').",
                "required": True,
            }
        ],
    },
]

MCP_RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "agentcert://benchmark/december-2026-summary",
        "name": "DevSentry AgentCert 51-MCP Empirical Benchmark & Drift Summary",
        "description": "Key findings from auditing 51 MCP configurations across 7 local probes, tiktoken decomposition, and longitudinal drift tracking.",
        "mimeType": "application/json",
    }
]


def _query_benchmark(raw_query: str) -> Dict[str, Any]:
    q = (raw_query or "").strip()
    if not _SAFE_QUERY_RE.match(q):
        return {
            "ok": False,
            "error": "Query must be 1-120 alphanumeric/package characters (e.g. 'stripe', 'sentry', 'all').",
        }
    q_low = q.lower()

    # Prefer live local registry.db when present on developer workstation
    if DEFAULT_DB_PATH.is_file():
        try:
            conn = sqlite3.connect(str(DEFAULT_DB_PATH))
            conn.row_factory = sqlite3.Row
            try:
                if q_low in {"all", "*", "list"}:
                    rows = conn.execute(
                        "SELECT slug, name, package_or_url, transport_mode, latest_verdict, latest_tool_count, "
                        "latest_token_tax, latest_manifest_sha256, plain_english "
                        "FROM targets WHERE COALESCE(lifecycle_status, 'active') = 'active' "
                        "AND package_or_url NOT LIKE '%[Vendor identifier embargoed%' "
                        "ORDER BY latest_token_tax DESC LIMIT 25"
                    ).fetchall()
                else:
                    like = f"%{q_low}%"
                    rows = conn.execute(
                        "SELECT slug, name, package_or_url, transport_mode, latest_verdict, latest_tool_count, "
                        "latest_token_tax, latest_manifest_sha256, plain_english "
                        "FROM targets WHERE COALESCE(lifecycle_status, 'active') = 'active' "
                        "AND package_or_url NOT LIKE '%[Vendor identifier embargoed%' "
                        "AND (lower(slug) LIKE ? OR lower(name) LIKE ? OR lower(package_or_url) LIKE ?) "
                        "ORDER BY latest_token_tax DESC LIMIT 15",
                        (like, like, like),
                    ).fetchall()
                if rows:
                    return {
                        "ok": True,
                        "source": "local_registry_db",
                        "matches": [
                            {
                                "slug": r["slug"],
                                "name": r["name"],
                                "package_or_url": r["package_or_url"],
                                "transport": r["transport_mode"],
                                "verdict": r["latest_verdict"],
                                "tools": r["latest_tool_count"],
                                "prompt_tokens_o200k": r["latest_token_tax"],
                                "manifest_sha256": (r["latest_manifest_sha256"] or "")[:32],
                                "summary": r["plain_english"],
                            }
                            for r in rows
                        ],
                    }
            finally:
                conn.close()
        except Exception:
            pass

    matches = [
        item
        for item in _BUNDLED_BENCHMARK
        if q_low in {"all", "*", "list"}
        or q_low in item["slug"].lower()
        or q_low in item["package"].lower()
        or q_low in item["note"].lower()
    ]
    return {
        "ok": True,
        "source": "bundled_dec2026_snapshot",
        "full_registry_url": "https://devsentry.ai/agentcert/",
        "matches": matches[:20],
    }


def _run_static_local_audit(include_remediation: bool = True) -> Dict[str, Any]:
    paths = discover_mcp_config_paths()
    if not paths:
        return {
            "ok": True,
            "configs_found": 0,
            "message": "No local IDE MCP configuration files detected in standard locations.",
        }
    raw_res = audit_config_files(paths, static_only=True, trust_workspace=False)
    clean = sanitize_audit_result_for_json(raw_res)
    if include_remediation:
        clean["recommended_cli_command"] = "uvx devsentry-agentcert audit-config --strip-exec --write-locked mcp.locked.json"
    return {"ok": True, **clean}


def _inspect_receipt_tool(receipt_json: str, trusted_pubkey_hex: Optional[str] = None) -> Dict[str, Any]:
    try:
        data = json.loads(receipt_json)
        if not isinstance(data, dict):
            return {"valid": False, "error": "Receipt JSON must decode to an object."}
    except Exception as exc:
        return {"valid": False, "error": f"Malformed receipt JSON: {exc}"}

    key_clean = (trusted_pubkey_hex or "").strip() or None
    ok, reasons = verify_receipt_and_live_drift(
        data,
        trusted_pubkey_hex=key_clean,
        require_trusted_key=bool(key_clean),
    )
    trust_level = "VERIFIED_TRUSTED_ISSUER" if (ok and key_clean) else ("SELF_SIGNED_UNTRUSTED_ISSUER" if ok else "INVALID")
    return {
        "valid": ok,
        "trust_level": trust_level,
        "reasons": reasons,
        "subject_domain": ((data.get("subject") or {}).get("domain") if isinstance(data.get("subject"), dict) else None),
        "manifest_sha256": (
            (data.get("subject") or {}).get("mcp_manifest_sha256") if isinstance(data.get("subject"), dict) else None
        ),
    }


def handle_mcp_request(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Processes a single JSON-RPC 2.0 message and returns a response dict (or None for notifications)."""
    method = msg.get("method")
    msg_id = msg.get("id")
    is_notification = "id" not in msg

    if not isinstance(method, str):
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32600, "message": "Invalid JSON-RPC request"}}

    if is_notification:
        return None

    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        client_proto = str(params.get("protocolVersion") or "2024-11-05")
        supported = {"2024-11-05", "2025-03-26", "2025-06-18"}
        negotiated = client_proto if client_proto in supported else "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "prompts": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {
                    "name": "devsentry-agentcert",
                    "version": __version__,
                },
                "instructions": (
                    "Read-only zero-egress MCP security auditor and 51-server empirical benchmark by DevSentry "
                    "(https://devsentry.ai/agentcert/)."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        t_name = str(params.get("name") or "")
        t_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if t_name == "lookup_mcp_benchmark":
            payload = _query_benchmark(str(t_args.get("query") or "all"))
            is_err = not payload.get("ok", True)
        elif t_name == "audit_local_mcp_configs":
            inc = bool(t_args.get("include_remediation", True))
            payload = _run_static_local_audit(include_remediation=inc)
            is_err = False
        elif t_name == "inspect_security_receipt":
            r_raw = str(t_args.get("receipt_json") or "")
            t_pub = t_args.get("trusted_pubkey_hex")
            payload = _inspect_receipt_tool(r_raw, str(t_pub) if t_pub else None)
            is_err = False
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unknown tool: {t_name}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": is_err,
            },
        }

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": MCP_PROMPTS}}

    if method == "prompts/get":
        p_name = str(params.get("name") or "")
        p_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if p_name == "audit-workstation-mcp-posture":
            text = (
                "Call `audit_local_mcp_configs` to inspect local IDE MCP configs statically, then cross-check each "
                "configured package with `lookup_mcp_benchmark` and summarize floating `@latest` risks, prompt token "
                "overhead, and `uvx devsentry-agentcert guard` pinning commands."
            )
        elif p_name == "evaluate-third-party-mcp-server":
            target = str(p_args.get("package_or_domain") or "the requested MCP server")
            text = (
                f"Call `lookup_mcp_benchmark` for `{target}` and evaluate its 7-probe security posture, prompt token "
                "footprint, OAuth 2.1 / transport posture, and recommended `agentcert guard` runtime flags."
            )
        else:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": f"Unknown prompt: {p_name}"}}

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "description": f"AgentCert security workflow: {p_name}",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            },
        }

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resources": MCP_RESOURCES}}

    if method == "resources/read":
        uri = str(params.get("uri") or "")
        if uri != "agentcert://benchmark/december-2026-summary":
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"}}
        summary_doc = {
            "corpus_size": 51,
            "public_configurations": 49,
            "embargoed_cvd_disclosures": 2,
            "published_eol_advisories": 1,
            "commercial_oauth21_rfc9728_endpoints_verified": 7,
            "highlights": [
                "Wire-only outputSchema (up to 171.2 KB on @sentry/mcp-server) and inline base64 PNG icons (74.0 KB on GitHub remote MCP) inflate naive tools/list counters by 2x to 5.1x.",
                "Hosted Remote OAuth MCPs drift without client config edits or version bumps: mcp.stripe.com (v1.0.0 -> v1.0.0) silently modified 7 of 10 tool schemas/prompts between Dec 19 and Dec 22 (SHA-256 d69b1a6ee45e -> f16ddb2af12d).",
                "Floating npx @latest packages mutated overnight, including @modelcontextprotocol/server-filesystem@latest adding delete_file and delete_directory (16 -> 18 tools).",
            ],
            "research_url": "https://devsentry.ai/research/mcp-token-tax-and-schema-drift/",
        }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(summary_doc, indent=2),
                    }
                ]
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_next_rpc_message(stream: Any) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Reads one JSON-RPC message supporting both MCP newline-delimited JSON and LSP Content-Length framing."""
    while True:
        line = stream.readline()
        if not line:
            return None, False
        if isinstance(line, bytes):
            s = line.decode("utf-8", errors="replace").strip()
        else:
            s = line.strip()
        if not s:
            continue

        if s.lower().startswith("content-length:"):
            length = int(s.split(":", 1)[1].strip())
            if length < 0 or length > 4 * 1024 * 1024:
                raise ValueError(f"Content-Length {length} exceeds 4 MiB limit")
            # Consume remaining headers up to blank line
            while True:
                hdr = stream.readline()
                if not hdr:
                    return None, True
                hdr_s = hdr.decode("utf-8", errors="replace").strip() if isinstance(hdr, bytes) else hdr.strip()
                if not hdr_s:
                    break
            body = stream.read(length)
            body_s = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
            return json.loads(body_s), True

        return json.loads(s), False


def run_mcp_stdio_server(initial_line: Optional[bytes] = None) -> int:
    """Runs the synchronous read-only MCP JSON-RPC 2.0 server loop over `stdin`/`stdout`."""
    in_buf = sys.stdin.buffer
    out_buf = sys.stdout.buffer

    def _emit(resp: Dict[str, Any], use_content_length: bool) -> None:
        raw = json.dumps(resp, separators=(",", ":")).encode("utf-8")
        if use_content_length:
            out_buf.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
        else:
            out_buf.write(raw + b"\n")
        out_buf.flush()

    if initial_line is not None:
        s0 = initial_line.decode("utf-8", errors="replace").strip()
        if s0:
            try:
                if s0.lower().startswith("content-length:"):
                    length = int(s0.split(":", 1)[1].strip())
                    if length < 0 or length > 4 * 1024 * 1024:
                        raise ValueError(f"Content-Length {length} exceeds 4 MiB limit")
                    while True:
                        hdr = in_buf.readline()
                        if not hdr or not hdr.strip():
                            break
                    body = in_buf.read(length)
                    first_msg = json.loads(body.decode("utf-8", errors="replace"))
                    resp0 = handle_mcp_request(first_msg)
                    if resp0 is not None:
                        _emit(resp0, True)
                else:
                    first_msg = json.loads(s0)
                    resp0 = handle_mcp_request(first_msg)
                    if resp0 is not None:
                        _emit(resp0, False)
            except Exception as exc:
                _emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}, False)

    while True:
        try:
            msg, use_cl = _read_next_rpc_message(in_buf)
        except Exception as exc:
            _emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}, False)
            continue
        if msg is None:
            break
        if not isinstance(msg, dict):
            _emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batch arrays not supported"}}, use_cl)
            continue
        resp = handle_mcp_request(msg)
        if resp is not None:
            _emit(resp, use_cl)
    return 0


def main() -> int:
    return run_mcp_stdio_server()


if __name__ == "__main__":
    sys.exit(main())
