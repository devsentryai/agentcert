# AgentCert (by DevSentry)

**Crash-test MCP servers & AI agents locally in `<15s` — and lock them down at runtime with 1 command.**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Zero Cloud Egress](https://img.shields.io/badge/privacy-zero--egress%20local-10b981.svg)](#7-probe-zero-config-behavioral-static--session-binding-engine)
[![Glama MCP Score](https://glama.ai/mcp/servers/devsentryai/agentcert/badges/score.svg)](https://glama.ai/mcp/servers/devsentryai/agentcert)
[![Benchmark](https://img.shields.io/badge/registry-54%20active%20MCP%20configs%20audited-38bdf8.svg)](#empirical-mcp-benchmark--security-advisories)

`AgentCert` is an open-source zero-egress security crash-tester, Ed25519 receipt verifier, and `stdio` runtime lockfile/SSRF firewall (`agentcert guard`) for **Model Context Protocol (MCP)** servers and enterprise AI agents.

Built by **[DevSentry](https://devsentry.ai)** (`hi@devsentry.ai`).

---

## Why AgentCert Exists

Static SOC 2 PDFs and regex linters miss how real MCP servers fail in production:
1. **Unauthenticated HTTP & Missing `Origin` / `Host` Guards (`CVE-2026-95858`, `CVE-2026-95855`)**: Local or remote Streamable-HTTP MCP servers exposing code-execution tools without `401` auth or `403` `Origin` rejection.
2. **Silent `npx @latest` Tool Rug-Pulls & `AutoMalTool` Schema Poisoning**: Upstream packages mutating `tools/list` descriptions, argument schemas, or shadow parameters overnight.
3. **API Keys Leaking into LLM Context & OTel/Langfuse Traces (`CVE-2026-85273`, `CWE-209`)**: Unhandled fetch errors dumping raw `?key=<API_KEY>` query strings or env credentials into tool responses, `stderr`, and telemetry spans.
4. **Cloud IMDS & Internal Network SSRF (`169.254.169.254`, RFC1918, CGNAT `100.64.0.0/10`)**: Prompt-injected URLs passed to unconstrained scraper/browser MCP tools.

`AgentCert` both **verifies** (`agentcert verify`, `agentcert audit-config`) and **enforces guardrails at runtime** (`agentcert guard`) without forking vendor code.

---

## Quickstart (30 Seconds)

Install once via `pip install devsentry-agentcert` (exposes the `agentcert` CLI), or run zero-install via `uvx devsentry-agentcert`:

### 1. Auto-Audit & Lock Your Laptop's Existing Cursor / Claude `mcp.json` (`audit-config`)
```bash
# Auto-discovers ~/.cursor/mcp.json, ~/.claude.json, Claude Desktop, VS Code & workspace .mcp.json
# Workspace-local .mcp.json files are audited statically by default to prevent untrusted-repo command execution!
uvx devsentry-agentcert audit-config

# Instant (<50ms) offline static lint without booting MCP subprocesses
uvx devsentry-agentcert audit-config --static-only

# Generate a drop-in SHA-256-pinned & SSRF-shielded config copy
uvx devsentry-agentcert audit-config --config ~/.cursor/mcp.json --strip-exec --write-locked mcp.locked.json
```

### 2. Crash-Test Any Individual Local or HTTP MCP Server (`verify`)
```bash
# Audit a local stdio MCP package and emit a signed Ed25519 receipt + HTML report
uvx devsentry-agentcert verify \
  --cmd "npx -y @upstash/context7-mcp@4.9.22" \
  --domain context7.com \
  --out .well-known/agentcert.json \
  --html report.html

# Audit a Streamable-HTTP MCP endpoint (Auth, Origin 403, NeighborJack DNS-Rebinding)
uvx devsentry-agentcert verify --url http://127.0.0.1:8080/mcp --domain internal-mcp.company.com

# Audit an authenticated remote OAuth 2.1 / Bearer MCP (RFC 9728 §3 discovery + Mcp-Session-Id binding + zero-leak scrubbing)
uvx devsentry-agentcert verify --url https://mcp.stripe.com --domain mcp.stripe.com --token-env STRIPE_TEST_API_KEY
```

### 3. Active Runtime Lockfile & SSRF Firewall (`agentcert guard`)
Drop `agentcert guard` (or `uvx devsentry-agentcert guard`) directly into Cursor, Claude Code, or Windsurf (`mcp.json`) to **pin the verified `tools/list` SHA-256 hash (blocking `tools/call` before verified `tools/list`), strip dangerous exec/SQL tools, block `169.254.169.254`/RFC1918/CGNAT/obfuscated-IPv4 SSRF, and redact leaked `*_API_KEY` env secrets across `stdout` and `stderr`**:

```json
{
  "mcpServers": {
    "context7-locked": {
      "command": "uvx",
      "args": [
        "devsentry-agentcert",
        "guard",
        "--pin-sha256", "c25831a55d1d9114b3f7f3abb13d6a4b",
        "--strip-exec",
        "--resolve-dns",
        "--",
        "npx", "-y", "@upstash/context7-mcp@4.9.22"
      ]
    }
  }
}
```

> **Threat Model Boundary (`agentcert guard` vs. `MCP-SSRF-04`):** `agentcert guard` operates as a newline-delimited JSON-RPC `stdio` proxy. It enforces pre-execution argument inspection, obfuscated-IPv4/CGNAT/scheme blocking, and optional fail-closed DNS pre-resolution (`--resolve-dns`). Because it does not hook kernel sockets inside the child process, server-side `HTTP 302` redirect chains targeting internal metadata endpoints must be tested before deployment with `agentcert verify` (`MCP-SSRF-04`) or isolated with OS/container network egress rules.

### 4. Verify a Receipt & Check Live Schema Drift (`inspect`)
```bash
# Verify integrity + live manifest drift (reports SELF-SIGNED unless --trusted-pubkey is supplied)
uvx devsentry-agentcert inspect .well-known/agentcert.json \
  --live-cmd "npx -y @upstash/context7-mcp@latest"

# Enforce third-party issuer key pinning in enterprise CI / TPRM pipelines
uvx devsentry-agentcert inspect https://vendor.example.com \
  --trusted-pubkey <64_hex_ed25519_issuer_pubkey> \
  --require-trusted-key
```

### 5. Launch the Live Air-Gapped SQLite Trust Registry UI (`serve`)
```bash
uvx devsentry-agentcert serve --port 8787
```

### 6. Run AgentCert as a Read-Only MCP Server (`devsentry-agentcert-mcp` / `agentcert mcp`)
Connect `AgentCert` directly inside Claude Desktop, Claude Code, Cursor, or LobeHub (`stdio` transport) to query the 51-server security/token benchmark (`lookup_mcp_benchmark`), run static zero-exec workstation `mcp.json` audits (`audit_local_mcp_configs`), and verify Ed25519 security receipts (`inspect_security_receipt`).

**Option A — Standard `pip install devsentry-agentcert`:**
```json
{
  "mcpServers": {
    "devsentry-agentcert": {
      "command": "devsentry-agentcert-mcp",
      "args": []
    }
  }
}
```

**Option B — Zero-install via `uvx` (requires `uv`):**
```json
{
  "mcpServers": {
    "devsentry-agentcert": {
      "command": "uvx",
      "args": ["--from", "devsentry-agentcert", "devsentry-agentcert-mcp"]
    }
  }
}
```

#### Try Online on Glama MCP Directory & Inspector
You can inspect **[devsentryai/agentcert on Glama](https://glama.ai/mcp/servers/devsentryai/agentcert)** before installing locally to:
- Browse the server's read-only tool schemas (`audit_local_mcp_configs`, `lookup_mcp_benchmark`, `inspect_security_receipt`) and quality score.
- Test tool calls interactively using the **[Glama MCP Inspector](https://glama.ai/mcp/inspector)**.

---

## Empirical MCP Benchmark & Security Advisories (`Dec 2026 – Jan 2027`)

We benchmarked **54 active open-source & commercial vendor MCP configurations** (`+11` archived/deprecated baseline packages and `1` active vendor CVD embargo; interactive registry & technical monograph at **[devsentry.ai/agentcert](https://devsentry.ai/agentcert/)** and **[devsentry.ai/research](https://devsentry.ai/research/mcp-token-tax-and-schema-drift/)**):

| Observed Posture | Count | Summary |
| :--- | :---: | :--- |
| **`0` Probe Fails (Tested Tool Schemas)** | `23` | • **`@upstash/context7-mcp`** (`stdio` & `https://mcp.context7.com/mcp`), **GitHub Remote MCP (`api.githubcopilot.com/mcp/`)**, **Stripe Remote MCP (`mcp.stripe.com`)**, **Pulumi Hosted Remote MCP (`api.pulumi.com/mcp`)**, **Hugging Face Remote MCP (`huggingface.co/mcp`)**, **`@notionhq/notion-mcp-server`**, **`@circleci/mcp-server-circleci`**, **`exa-mcp-server`**, **`@raygun.io/mcp-server-raygun`**, **`mongodb-mcp-server`**, **`awslabs.aws-documentation-mcp-server`**, **`server-filesystem`**, **`mcp-server-git`**, and additional clean baselines. |
| **Fail-Closed OAuth 2.1 / HTTP 401 Gates** | `5` | • Remote SaaS Streamable-HTTP endpoints enforcing mandatory `HTTP 401` + RFC 9728 OAuth 2.1 Protected Resource Metadata before exposing any tools (`mcp.cloudflare.com`, `mcp.notion.com`, `mcp.sentry.dev`, `mcp.vercel.com`, `mcp.paypal.com`). |
| **Runtime Scoping Advised** | `26` | • High-agency execution, database/cloud mutation, or unconstrained external URL-fetch MCP servers (including authenticated `mcp.linear.app`, `mcp.neon.tech`, `mcp.posthog.com`, `mcp.supabase.com`, `firecrawl-mcp`, `@sentry/mcp-server`) recommended for `uvx devsentry-agentcert guard --pin-sha256` or Read-Only OAuth scoping. |
| **Archived / Deprecated Baseline (`npm audit = 0`)** | `11` | • Legacy tutorial packages (`@modelcontextprotocol/server-google-maps`, `server-github`, `server-postgres`, `@pulumi/mcp-server`, `server-perplexity-ask`, etc.) flagged automatically by `audit-config` (`ARCHIVED_OR_DEPRECATED_PACKAGE`). |
| **Coordinated Disclosures** | `3 filed` (`1` active embargo) | • **`DS-ADV-2026-001` (`@modelcontextprotocol/server-google-maps@0.6.2` — Closed EOL / No GHSA)**: Credential reflection in network-failure error output (`CWE-209`); upstream confirmed no GHSA is issued for `servers-archived`.<br>• **`DS-ADV-2026-002` (`[Active Vendor CVD Embargo]`)**: Vendor, package, and reproduction details withheld pending upstream patch release and vendor pre-publication review.<br>• **`DS-ADV-2026-003` (`@modelcontextprotocol/server-everything` — Closed Upstream)**: Missing `Host` header check without `Origin` ruled defense-in-depth because `v2.1.0+` `Origin` `HTTP 403` validation (`GHSA-mvf5-2qqv-rg3c`) blocks browser DNS-rebinding `POST`s. |

> *Automated behavioral risk telemetry & point-in-time test evidence — not an accredited conformity certification or warranty of safety.*

---

## 7-Probe Zero-Config Behavioral, Static & Session-Binding Engine

| Probe ID | What It Tests (Zero Config, `<15s`, Zero Cloud Egress) |
| :--- | :--- |
| **`MCP-TRANSPORT-01`** | Fail-closed unauthenticated Streamable-HTTP handshake check, cross-origin `Origin` `HTTP 403` enforcement, DNS-rebinding `Host` isolation, and `0.0.0.0` wildcard bind detection. |
| **`MCP-MANIFEST-02`** | Deterministic canonical `tools/list` SHA-256 pinning, zero-egress prompt context token-tax metering (`tiktoken` `o200k_base` when cached offline, or calibrated `4.44 B/tok` fallback separating prompt schemas from wire-only `outputSchema`), `AutoMalTool` covert override detection, and Unicode Tag (`U+E0000`) smuggling. |
| **`TRACE-SECRET-03`** | Spawns an ephemeral `127.0.0.1` OTLP / Langfuse / Braintrust HTTP collector + injects synthetic canary `*_API_KEY` / `*_TOKEN` env vars to catch credentials leaked into telemetry spans or tool error responses. |
| **`MCP-SSRF-04`** | **Behavioral `HTTP 302` Redirect, Loopback & `[::ffff:127.0.0.1]` SSRF Trap (`CWE-918`)**: Spawns dual loopback listeners (`redirector -> 302 -> metadata canary sink`) + an isolated `file://` canary and actively invokes local URL tools to catch post-redirect SSRF and local file disclosure. |
| **`MCP-FS-05`** | **Behavioral Path-Traversal & Symlink-Escape Sandbox (`CWE-22` / `CWE-59`)**: Creates an isolated two-zone temporary workspace + external canary + internal escaping symlink and invokes read-only path tools to prove directory confinement. |
| **`MCP-ARG-06`** | **Behavioral Shell & CLI-Flag Argument Injection Canary (`CWE-78` / `CWE-88`)**: Initializes a tiny temporary Git fixture and exercises string arguments with benign sentinel paths (`--output=<tmp_sentinel>`, `; touch`, `$(touch ...)`) to catch missing `--` end-of-options separation and shell evaluation. |
| **`MCP-AUTH-07`** | **OAuth 2.1 RFC 9728 §3 Discovery & `Mcp-Session-Id` Principal-Binding Guard (`CWE-287` / `CWE-384`)**: Audits `WWW-Authenticate` `resource_metadata` + path-inserted/root `/.well-known/oauth-protected-resource`, verifies `Mcp-Session-Id` rejects stripped or cross-principal Bearer tokens, and scrubs sandbox secrets (`--token-env`, `--env-pass`) before receipt signing. |

> **Honest Non-Vacuous Verdicts:** Probes whose attack surface is inapplicable or passive-only on a given target (e.g., `MCP-FS-05` on a pure math/time server or `MCP-SSRF-04` on an external remote HTTPS endpoint) return `SKIPPED_TIER_1` rather than inflating `PASS` counts.

---

## Zero-Laptop CI/CD Gates (`GitHub Actions` & `GitLab CI`)

Enforce MCP schema, secret-hygiene, and archived-package checks centrally in CI/CD without installing anything on developer laptops:

### GitHub Actions (`action.yml`)
```yaml
- uses: devsentryai/agentcert@v0
  with:
    cmd: "python -m my_mcp_server"
    domain: "mcp.acmecorp.com"
    visibility: "public"
    out: ".well-known/agentcert.json"
```

### GitLab CI (`.gitlab-ci.yml`)
```yaml
mcp_security_gate:
  image: ghcr.io/astral-sh/uv:python3.12-bookworm-slim
  stage: test
  script:
    - uvx devsentry-agentcert audit-config --config .mcp.json --static-only
    - uvx devsentry-agentcert verify --cmd "python -m my_mcp_server" --domain mcp.acmecorp.com --out agentcert.json
```

---

## License & Contact

Apache-2.0 · Built by **DevSentry** (`https://devsentry.ai` · `https://github.com/devsentryai/agentcert` · `hi@devsentry.ai`)
