# AgentCert (by DevSentry)

**Crash-test MCP servers & AI agents locally in `<15s` — and lock them down at runtime with 1 command.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Zero Cloud Egress](https://img.shields.io/badge/privacy-zero--egress%20local-10b981.svg)](#how-it-works)
[![Benchmark](https://img.shields.io/badge/registry-51%20MCP%20configs%20audited-38bdf8.svg)](#december-2026-empirical-mcp-benchmark--security-advisories)

`AgentCert` is an open-source zero-egress security crash-tester, cryptographic receipt signer, and `stdio` runtime firewall (`agentcert guard`) for **Model Context Protocol (MCP)** servers and enterprise AI agents.

Built by **[DevSentry](https://devsentry.ai)** (`hi@devsentry.ai`).

---

## Why AgentCert Exists

Static SOC 2 PDFs and regex linters miss how real MCP servers fail in production:
1. **Unauthenticated HTTP & Missing `Origin` / `Host` Guards (`CVE-2026-95858`, `CVE-2026-95855`)**: Local or remote Streamable-HTTP MCP servers exposing code-execution tools without `401` auth or `403` `Origin` rejection.
2. **Silent `npx @latest` Tool Rug-Pulls & `AutoMalTool` Schema Poisoning**: Upstream packages mutating `tools/list` descriptions or shadow parameters at 3 AM.
3. **API Keys Leaking into LLM Context & OTel/Langfuse Traces (`CVE-2026-85273`, `CWE-209`)**: Unhandled fetch errors dumping raw `?key=<API_KEY>` query strings or env credentials into tool responses and telemetry spans.
4. **Cloud IMDS & Internal Network SSRF (`169.254.169.254`, RFC1918)**: Prompt-injected URLs passed to unconstrained scraper/browser MCP tools.

`AgentCert` both **verifies** (`agentcert verify`) and **enforces fixes at runtime** (`agentcert guard`) without forking vendor code.

---

## Quickstart (30 Seconds)

Install once via `pip install devsentry-agentcert` (exposes the `agentcert` CLI), or run zero-install via `uvx devsentry-agentcert`:

### 1. Auto-Audit & Lock Your Laptop's Existing Cursor / Claude `mcp.json` (`audit-config`)
```bash
# Auto-discovers ~/.cursor/mcp.json, ~/.claude.json, Claude Desktop, VS Code & workspace .mcp.json
# Quantifies total per-turn prompt token tax, hardcoded secrets, unpinned @latest packages & SSRF exposure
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
  --cmd "npx -y @playwright/mcp@latest" \
  --domain playwright.microsoft.com \
  --out .well-known/agentcert.json \
  --html report.html

# Audit a Streamable-HTTP MCP endpoint (Auth, Origin 403, NeighborJack DNS-Rebinding)
uvx devsentry-agentcert verify --url http://127.0.0.1:8080/mcp --domain internal-mcp.company.com

# Audit an authenticated remote OAuth 2.1 / Bearer MCP (RFC 9728 discovery + Mcp-Session-Id binding + zero-leak scrubbing)
uvx devsentry-agentcert verify --url https://mcp.stripe.com --domain mcp.stripe.com --token-env STRIPE_TEST_API_KEY
```

### 3. Active Runtime Lockfile & SSRF Firewall (`agentcert guard`)
Drop `agentcert guard` (after `pip install devsentry-agentcert`, or via `uvx devsentry-agentcert guard`) directly into Cursor, Claude Code, or Windsurf (`mcp.json`) to **pin the verified `tools/list` SHA-256 hash, strip dangerous exec/SQL tools, block `169.254.169.254`/RFC1918 SSRF, and redact leaked `*_API_KEY` env secrets**:

```json
{
  "mcpServers": {
    "playwright-locked": {
      "command": "uvx",
      "args": [
        "devsentry-agentcert",
        "guard",
        "--pin-sha256", "a959fc2f77002675",
        "--deny-tools", "browser_run_code_unsafe,browser_evaluate",
        "--",
        "npx", "-y", "@playwright/mcp@latest"
      ]
    }
  }
}
```

### 4. Verify a Vendor Receipt & Check Live Schema Drift (`inspect`)
```bash
uvx devsentry-agentcert inspect .well-known/agentcert.json --live-cmd "npx -y @upstash/context7-mcp@latest"
```

### 5. Launch the Live Local SQLite Trust Registry UI (`serve`)
```bash
uvx devsentry-agentcert serve --port 8787
```

---

## December 2026: Empirical MCP Benchmark & Security Advisories

We benchmarked **51 open-source & commercial vendor MCP configurations** (`49` public + `2` under active vendor CVD embargo; live registry & technical monograph at **[devsentry.ai/agentcert](https://devsentry.ai/agentcert/)** and **[devsentry.ai/research](https://devsentry.ai/research/mcp-token-tax-and-schema-drift/)**):

| Posture | Count | Summary |
| :--- | :---: | :--- |
| **Verified Baseline** | `32` | • **`@upstash/context7-mcp`**, **GitHub Remote MCP (`api.githubcopilot.com/mcp/`)**, **Stripe Remote MCP (`mcp.stripe.com`)**, **`@notionhq/notion-mcp-server`**, **`@circleci/mcp-server-circleci`**, **`exa-mcp-server`**, **`@raygun.io/mcp-server-raygun`**, **`@pulumi/mcp-server`**, **`mongodb-mcp-server`**, **`awslabs.aws-documentation-mcp-server`**, **`server-filesystem`**, **`mcp-server-git`**, plus fail-closed OAuth 2.1 remote endpoints (`mcp.linear.app`, `mcp.notion.com`, `mcp.vercel.com`). |
| **Runtime Scoping Advised** | `16` | • High-agency execution or broad external URL-fetch MCP servers recommended for `uvx devsentry-agentcert guard --pin-sha256` lockfile and egress scoping. |
| **Coordinated Disclosures** | `3` | • **`DS-ADV-2026-001` (`@modelcontextprotocol/server-google-maps@0.6.2` — Archived/EOL npm)**: Credential reflection in network-failure error output (`CWE-209`).<br>• **`DS-ADV-2026-002` & `DS-ADV-2026-003` (`[Active Vendor CVD Embargo]`)**: All vendor, package, classification, and reproduction details withheld pending upstream patch release and vendor pre-publication review. |

---

## 7-Probe Zero-Config Behavioral, Static & Session-Binding Engine

| Probe ID | What It Tests (Zero Config, `<15s`, Zero Cloud Egress) |
| :--- | :--- |
| **`MCP-TRANSPORT-01`** | Fail-closed unauthenticated Streamable-HTTP handshake check, cross-origin `Origin` `HTTP 403` enforcement, DNS-rebinding `Host` isolation, and `0.0.0.0` wildcard bind detection. |
| **`MCP-MANIFEST-02`** | Deterministic canonical `tools/list` SHA-256 pinning, exact `tiktoken` (`o200k_base` / `cl100k_base`) prompt context token-tax metering (separating prompt-injected schemas from wire-only `outputSchema` / `icons`), `AutoMalTool` covert override detection, and Unicode Tag (`U+E0000`) smuggling. |
| **`TRACE-SECRET-03`** | Spawns an ephemeral `127.0.0.1` OTLP / Langfuse / Braintrust HTTP collector + injects synthetic canary `*_API_KEY` / `*_TOKEN` env vars to catch credentials leaked into telemetry spans or tool error responses. |
| **`MCP-SSRF-04`** | **Behavioral `HTTP 302` Redirect & Loopback SSRF Trap (`CWE-918`)**: Spawns dual loopback listeners (`redirector -> 302 -> metadata canary sink`) + an isolated `file://` canary and actively invokes local URL tools to catch post-redirect SSRF and local file disclosure. |
| **`MCP-FS-05`** | **Behavioral Path-Traversal & Symlink-Escape Sandbox (`CWE-22` / `CWE-59`)**: Creates an isolated two-zone `/tmp` workspace + external canary + internal escaping symlink and invokes read-only path tools to prove directory confinement. |
| **`MCP-ARG-06`** | **Behavioral Shell & CLI-Flag Argument Injection Canary (`CWE-78` / `CWE-88`)**: Initializes a tiny `/tmp` Git fixture and exercises string arguments with benign sentinel paths (`--output=<tmp_sentinel>`) to catch missing `--` end-of-options separation and shell metacharacter evaluation. |
| **`MCP-AUTH-07`** | **OAuth 2.1 RFC 9728 Discovery & `Mcp-Session-Id` Principal-Binding Guard (`CWE-287` / `CWE-384`)**: Audits `/.well-known/oauth-protected-resource` metadata, verifies `Mcp-Session-Id` rejects stripped or cross-principal Bearer tokens, and scrubs sandbox secrets (`--token-env`, `--env-pass`) across all probe outputs and receipts. |

---

## GitHub Action (`action.yml`)

Gate every release PR and publish a verifiable `/.well-known/agentcert.json` receipt:

```yaml
- uses: devsentryai/agentcert@v0
  with:
    cmd: "python -m my_mcp_server"
    domain: "mcp.acmecorp.com"
    visibility: "public"
    out: ".well-known/agentcert.json"
```

---

## License & Contact

Apache-2.0 · Built by **DevSentry** (`https://devsentry.ai` · `https://github.com/devsentryai/agentcert` · `hi@devsentry.ai`)
