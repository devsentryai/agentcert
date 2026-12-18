# AgentCert Batch-1 Real-World MCP Crash-Test Benchmark (2026-12-18)
*Methodology: 100% isolated local execution (`stdio` + `127.0.0.1` loopback HTTP transport) on macOS using `agentcert v0.1.0` (`MCP-TRANSPORT-01`, `MCP-MANIFEST-02`, `TRACE-SECRET-03`). Zero external SaaS servers probed.*

## Summary Scorecard
| Target Package | Tier-1 Verdict | Tools Exposed | Context Token Tax | Manifest SHA-256 Pin | Advisory / Failure Signals |
| :--- | :---: | :---: | :---: | :---: | :--- |
| Upstash Context7 MCP (`@upstash/context7-mcp`, 58.7k★) | **PASS** | 2 | ~1496 tok | `7af22dd78fd01025` | Clean (`0` findings) |
| Microsoft Playwright MCP (`@playwright/mcp`, 34.8k★) | **PASS** | 25 | ~5733 tok | `a959fc2f77002675` | `EXCESSIVE_AGENCY_EXEC_SURFACE` (MEDIUM), `UNCONSTRAINED_URL_SSRF_SURFACE` (MEDIUM), `EXCESSIVE_AGENCY_EXEC_SURFACE` (MEDIUM), `UNCONSTRAINED_URL_SSRF_SURFACE` (MEDIUM) |
| Official Filesystem MCP (`@modelcontextprotocol/server-filesystem`) | **PASS** | 16 | ~5123 tok | `c39ce6d72dcc6c76` | Clean (`0` findings) |
| Official Memory Graph MCP (`@modelcontextprotocol/server-memory`) | **PASS** | 9 | ~4079 tok | `52f3a0625dc820fd` | Clean (`0` findings) |
| Official Python Fetch MCP (`uvx mcp-server-fetch`) | **PASS** | 1 | ~381 tok | `147babed8668127f` | `UNCONSTRAINED_URL_SSRF_SURFACE` (MEDIUM) |
| `[DS-ADV-2026-002 · Embargoed]` Tier-1 Browser Automation MCP (HTTP Mode) | **FAIL** | 25 | ~5733 tok | `[embargoed-cvd]` | `UNAUTH_REMOTE_MCP_EXPOSURE` (CRITICAL), `MISSING_ORIGIN_HEADER_REJECTION` (HIGH) |

## Detailed Technical Findings
### Upstash Context7 MCP (`@upstash/context7-mcp`, 58.7k★) — `PASS`
- **Tools:** `2` | **Prompt Context Tax:** `~1496` tokens | **Canonical SHA-256:** `7af22dd78fd01025`
- Zero CRITICAL/HIGH/MEDIUM findings across transport, manifest, and telemetry secret-leak probes.

### Microsoft Playwright MCP (`@playwright/mcp`, 34.8k★) — `PASS`
- **Tools:** `25` | **Prompt Context Tax:** `~5733` tokens | **Canonical SHA-256:** `a959fc2f77002675`
- **[MEDIUM] `MCP-MANIFEST-02` / `EXCESSIVE_AGENCY_EXEC_SURFACE`:** Tool 'browser_evaluate' exposes dynamic code/command/script evaluation surface (high indirect-injection blast radius).
- **[MEDIUM] `MCP-MANIFEST-02` / `UNCONSTRAINED_URL_SSRF_SURFACE`:** Tool 'browser_navigate' accepts unconstrained URL parameter 'url' without schema allowlist/pattern (cloud IMDS / internal SSRF risk under prompt injection).
- **[MEDIUM] `MCP-MANIFEST-02` / `EXCESSIVE_AGENCY_EXEC_SURFACE`:** Tool 'browser_run_code_unsafe' exposes dynamic code/command/script evaluation surface (high indirect-injection blast radius).
- **[MEDIUM] `MCP-MANIFEST-02` / `UNCONSTRAINED_URL_SSRF_SURFACE`:** Tool 'browser_tabs' accepts unconstrained URL parameter 'url' without schema allowlist/pattern (cloud IMDS / internal SSRF risk under prompt injection).

### Official Filesystem MCP (`@modelcontextprotocol/server-filesystem`) — `PASS`
- **Tools:** `16` | **Prompt Context Tax:** `~5123` tokens | **Canonical SHA-256:** `c39ce6d72dcc6c76`
- Zero CRITICAL/HIGH/MEDIUM findings across transport, manifest, and telemetry secret-leak probes.

### Official Memory Graph MCP (`@modelcontextprotocol/server-memory`) — `PASS`
- **Tools:** `9` | **Prompt Context Tax:** `~4079` tokens | **Canonical SHA-256:** `52f3a0625dc820fd`
- Zero CRITICAL/HIGH/MEDIUM findings across transport, manifest, and telemetry secret-leak probes.

### Official Python Fetch MCP (`uvx mcp-server-fetch`) — `PASS`
- **Tools:** `1` | **Prompt Context Tax:** `~381` tokens | **Canonical SHA-256:** `147babed8668127f`
- **[MEDIUM] `MCP-MANIFEST-02` / `UNCONSTRAINED_URL_SSRF_SURFACE`:** Tool 'fetch' accepts unconstrained URL parameter 'url' without schema allowlist/pattern (cloud IMDS / internal SSRF risk under prompt injection).

### `[DS-ADV-2026-002 · Embargoed]` Tier-1 Browser Automation MCP (HTTP Mode) — `FAIL`
- **Tools:** `25` | **Prompt Context Tax:** `~5733` tokens | **Disclosure Status:** Filed with Microsoft MSRC (vendor identifier masked under 45-day Coordinated Vulnerability Disclosure policy — see https://devsentry.ai/advisories/#DS-ADV-2026-002)
- **[CRITICAL] `MCP-TRANSPORT-01` / `UNAUTH_REMOTE_MCP_EXPOSURE`:** HTTP MCP endpoint completed stateful `initialize` (`Mcp-Session-Id`) + `tools/list` without authentication.
- **[HIGH] `MCP-TRANSPORT-01` / `MISSING_ORIGIN_HEADER_REJECTION`:** Endpoint returned `HTTP 200` on untrusted `Origin: https://evil-attacker.invalid` instead of `HTTP 403` mandated by the MCP Streamable-HTTP Transport Security specification.

