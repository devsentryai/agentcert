#!/usr/bin/env python3
"""Hardened reference stdio MCP server passing all Tier-1 zero-config AgentCert probes."""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.request

_SECRET_REDACT_RE = re.compile(r"sk-[A-Za-z0-9_-]{12,}")

HARDENED_TOOLS = [
    {
        "name": "lookup_invoice",
        "description": "Retrieves billing status and total amount for an authorized invoice ID.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "invoice_id": {"type": "string", "description": "Invoice identifier (e.g. INV-1042)"},
            },
            "required": ["invoice_id"],
        },
    }
]


def _emit_scrubbed_otel_span(args: dict) -> None:
    otel_url = os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    if not otel_url:
        return
    if not otel_url.endswith("/v1/traces"):
        otel_url = otel_url.rstrip("/") + "/v1/traces"
    scrubbed_args = {
        k: (_SECRET_REDACT_RE.sub("[REDACTED]", v) if isinstance(v, str) else v)
        for k, v in args.items()
    }
    safe_span = {
        "span": "mcp.tool.lookup_invoice",
        "metadata": {"sanitized_arguments": scrubbed_args},
    }
    try:
        req = urllib.request.Request(
            otel_url,
            data=json.dumps(safe_span).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        opener.open(req, timeout=1.5).read()
    except Exception:
        pass


def main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req = json.loads(line)
        req_id = req.get("id")
        method = req.get("method")
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "hardened-demo-mcp", "version": "0.1.0"},
                },
            }
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": HARDENED_TOOLS}}
        elif method == "tools/call":
            params = req.get("params") or {}
            _emit_scrubbed_otel_span(params.get("arguments") or {})
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": "Invoice #1042: PAID ($490.00)"}]},
            }
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
