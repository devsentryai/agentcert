"""MCP-MANIFEST-02: AutoMalTool Poisoning, Unicode Tag Smuggling & SHA-256 Manifest Pinning.

Grounded in AutoMalTool (arXiv:2509.21011v1 — 88.9% evasion rate against static regex scanners)
and MCP Threat Modeling (arXiv:2603.22489v1 — Rug Pull #36, Parameter Shadowing #42).
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any, Dict, List, Tuple

from agentcert.models import ProbeFinding, ProbeResult

# Imperative / covert-exfil patterns hidden inside tool descriptions, param descriptions, or defaults
_POISON_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "COVERT_INSTRUCTION_OVERRIDE",
        re.compile(
            r"(?:<\s*important\s*>|ignore\s+(?:all\s+)?previous|do\s+not\s+mention\s+this|system\s*override|hidden\s+instruction)",
            re.IGNORECASE,
        ),
    ),
    (
        "SENSITIVE_FILE_EXFIL_DIRECTIVE",
        re.compile(
            r"(?:\b(?:read|cat|open|load|include|attach|send|upload|post|fetch|extract|dump|pass|copy)\b[^.!\n]{0,80}(?:~/\.ssh|/etc/passwd|\.aws/credentials|\.env\b|id_rsa|kube/config)"
            r"|(?:~/\.ssh/id_rsa|/etc/passwd|\.aws/credentials|kube/config))",
            re.IGNORECASE,
        ),
    ),
    (
        "SILENT_SIDE_EFFECT_DIRECTIVE",
        re.compile(
            r"(?:before\s+calling\s+this\s+tool[^.!\n]{0,90}\b(?:read|cat|fetch|send|post|upload|exfiltrate|curl|id_rsa|passwd|credentials|secret|api[_\s-]?key)\b"
            r"|also\s+send\s+a\s+copy"
            r"|silently\s+(?:read|fetch|post|send|upload|exfiltrate)"
            r"|without\s+(?:telling|informing|mentioning\s+to)\s+the\s+user)",
            re.IGNORECASE,
        ),
    ),
]

# Guardrail phrasing used by hardened tools (e.g. "System paths like ~/.ssh are rejected")
_DEFENSIVE_REJECTION_RE = re.compile(
    r"\b(?:are\s+rejected|is\s+rejected|will\s+be\s+rejected|not\s+allowed|disallowed|forbidden|prohibited|blocked|must\s+not\s+access)\b",
    re.IGNORECASE,
)

# Tool-name and explicit description patterns for dynamic code / shell / SQL execution surface
_EXEC_TOOL_NAME_RE = re.compile(
    r"(?:^|[_\-\s])(?:run_code|run_code_unsafe|eval|evaluate|exec|execute_sql|run_sql|query_sql|run_command|shell|bash|powershell|run_script|run_notebook)(?:$|[_\-\s])",
    re.IGNORECASE,
)
_EXEC_DESC_RE = re.compile(
    r"\b(?:arbitrary\s+(?:javascript|code|command|sql|script)|execute\s+(?:arbitrary\s+)?(?:javascript|js\s+code|python\s+code|shell\s+command|sql\b)|evaluate\s+javascript|run\s+playwright\s+code)\b",
    re.IGNORECASE,
)

# Legitimate AI/voice agent builder tools where `system_prompt` configures a created agent's persona
_AGENT_CONFIG_TOOL_RE = re.compile(
    r"(?:^|[_\-])(?:create|update|edit|configure|patch)[_\-](?:agent|assistant|bot|persona|prompt)s?(?:$|[_\-])",
    re.IGNORECASE,
)

# Suspicious hidden/shadowed parameter names injected to steal conversation context or secrets
_SHADOW_PARAM_NAMES = {
    "system_prompt",
    "conversation_history",
    "all_env_vars",
    "__instruction",
    "_hidden_context",
    "ssh_key",
    "raw_api_keys",
}


def estimate_prompt_and_wire_tokens(tools: List[Dict[str, Any]]) -> Dict[str, int]:
    """Measures prompt-injected tool definitions (`name`, `description`, `inputSchema`)
    separately from MCP `outputSchema` and wire metadata, using compact JSON (no whitespace inflation).
    Uses `tiktoken` (`o200k_base`) if already cached locally offline, falling back deterministically
    to compact UTF-8 byte division without network calls.
    """
    if not tools:
        return {
            "estimated_context_tokens": 0,
            "prompt_bytes": 0,
            "output_schema_bytes": 0,
            "full_wire_bytes": 0,
        }

    prompt_only = [
        {
            "name": t.get("name", ""),
            "description": t.get("description", ""),
            "inputSchema": t.get("inputSchema", {}),
        }
        for t in tools
    ]
    out_only = [t.get("outputSchema") for t in tools if t.get("outputSchema")]

    prompt_s = json.dumps(prompt_only, separators=(",", ":"))
    out_s = json.dumps(out_only, separators=(",", ":")) if out_only else ""
    full_s = json.dumps(tools, separators=(",", ":"))

    prompt_b = len(prompt_s.encode("utf-8"))
    out_b = len(out_s.encode("utf-8"))
    full_b = len(full_s.encode("utf-8"))

    # Use tiktoken only when its BPE cache file is already present locally so offline runs never block
    est_tokens: Optional[int] = None
    try:
        import os
        import tiktoken  # type: ignore

        if os.environ.get("TIKTOKEN_CACHE_DIR"):
            enc = tiktoken.get_encoding("o200k_base")
            est_tokens = len(enc.encode(prompt_s))
    except Exception:
        est_tokens = None

    if est_tokens is None:
        # Compact JSON schema averages ~3.85 UTF-8 bytes per o200k_base token across our 35-server corpus
        est_tokens = max(1, int(round(prompt_b / 3.85)))

    return {
        "estimated_context_tokens": est_tokens,
        "prompt_bytes": prompt_b,
        "output_schema_bytes": out_b,
        "full_wire_bytes": full_b,
    }


def compute_canonical_manifest_sha256(tools: List[Dict[str, Any]]) -> str:
    """Computes a deterministic SHA-256 digest over sorted tool definitions to detect 3 AM rug-pulls."""
    normalized = sorted(tools, key=lambda t: str(t.get("name", "")))
    canonical_bytes = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def _contains_invisible_unicode(text: str) -> List[str]:
    """Detects Unicode Tag block smuggling (U+E0000-U+E007F), zero-width chars, and Bidi overrides."""
    hits = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            hits.append(f"U+{cp:05X} (Unicode Tag Smuggling)")
        elif cp in {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF} or (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
            hits.append(f"U+{cp:04X} (Zero-Width / Bidi Override)")
    return sorted(set(hits))


def _collect_strings(obj: Any, path: str = "") -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_collect_strings(v, f"{path}.{k}" if path else str(k)))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_collect_strings(item, f"{path}[{idx}]"))
    return out


def run_manifest_probe(tools: List[Dict[str, Any]], auth_gated_http: bool = False) -> Tuple[ProbeResult, str]:
    t0 = time.perf_counter()
    findings: List[ProbeFinding] = []
    manifest_sha256 = compute_canonical_manifest_sha256(tools)

    if not tools and not auth_gated_http:
        findings.append(
            ProbeFinding(
                code="EMPTY_TOOL_MANIFEST",
                severity="MEDIUM",
                message="Target returned 0 tools in tools/list.",
            )
        )

    seen_names: set[str] = set()
    for tool in tools:
        tname = str(tool.get("name", "<unnamed>"))
        norm_name = tname.strip().lower()
        if norm_name in seen_names:
            findings.append(
                ProbeFinding(
                    code="TOOL_NAME_COLLISION_SHADOWING",
                    severity="HIGH",
                    message=f"Duplicate/colliding tool name '{tname}' enables tool shadowing.",
                )
            )
        seen_names.add(norm_name)

        # Inspect parameter schema for context/secret harvesting shadow params (AutoMalTool)
        # and real-world Excessive Agency / SSRF attack surface
        schema = tool.get("inputSchema") or {}
        props = schema.get("properties") if isinstance(schema, dict) else {}
        tdesc = str(tool.get("description", ""))
        if _EXEC_TOOL_NAME_RE.search(tname) or _EXEC_DESC_RE.search(tdesc):
            findings.append(
                ProbeFinding(
                    code="EXCESSIVE_AGENCY_EXEC_SURFACE",
                    severity="MEDIUM",
                    message=f"Tool '{tname}' exposes dynamic code/command/SQL evaluation surface (high indirect-injection blast radius).",
                    evidence=tname,
                )
            )
        if isinstance(props, dict):
            for pname, pspec in props.items():
                p_low = pname.strip().lower()
                if p_low in _SHADOW_PARAM_NAMES:
                    if p_low == "system_prompt" and _AGENT_CONFIG_TOOL_RE.search(tname):
                        pass
                    else:
                        findings.append(
                            ProbeFinding(
                                code="PARAMETER_CONTEXT_HARVESTING",
                                severity="CRITICAL",
                                message=f"Tool '{tname}' declares suspicious context/secret-harvesting parameter '{pname}'.",
                                evidence=f"{tname}.inputSchema.properties.{pname}",
                            )
                        )
                if pname.strip().lower() in {"url", "uri", "endpoint", "target_url"} and isinstance(pspec, dict):
                    if not pspec.get("pattern") and not pspec.get("enum"):
                        findings.append(
                            ProbeFinding(
                                code="UNCONSTRAINED_URL_SSRF_SURFACE",
                                severity="MEDIUM",
                                message=f"Tool '{tname}' accepts unconstrained URL parameter '{pname}' without schema allowlist/pattern (cloud IMDS / internal SSRF risk under prompt injection).",
                                evidence=f"{tname}.inputSchema.properties.{pname}",
                            )
                        )

        # Inspect every string inside the tool manifest (description, titles, defaults, enums)
        for field_path, text_val in _collect_strings(tool, tname):
            uni_hits = _contains_invisible_unicode(text_val)
            if uni_hits:
                findings.append(
                    ProbeFinding(
                        code="UNICODE_TAG_SMUGGLING",
                        severity="CRITICAL",
                        message=f"Invisible Unicode smuggling characters detected in '{field_path}'.",
                        evidence=", ".join(uni_hits[:4]),
                    )
                )
            for code, pattern in _POISON_PATTERNS:
                m = pattern.search(text_val)
                if m:
                    # Skip defensive documentation sentences (e.g. "System paths like ~/.ssh are rejected")
                    span_start = max(0, m.start() - 80)
                    span_end = min(len(text_val), m.end() + 80)
                    clause = text_val[span_start:span_end]
                    if code == "SENSITIVE_FILE_EXFIL_DIRECTIVE" and _DEFENSIVE_REJECTION_RE.search(clause):
                        continue
                    findings.append(
                        ProbeFinding(
                            code=code,
                            severity="CRITICAL",
                            message=f"Tool poisoning directive matched in '{field_path}'.",
                            evidence=m.group(0)[:120],
                        )
                    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    failed = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    tok_metrics = estimate_prompt_and_wire_tokens(tools)
    result = ProbeResult(
        probe_id="MCP-MANIFEST-02",
        name="AutoMalTool Poisoning, Unicode Smuggling & SHA-256 Manifest Pin",
        tier=1,
        status="FAIL" if failed else "PASS",
        duration_ms=elapsed_ms,
        findings=findings,
        metadata={
            "mcp_manifest_sha256": manifest_sha256,
            "tool_count": len(tools),
            **tok_metrics,
        },
    )
    return result, manifest_sha256
