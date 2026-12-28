"""MCP-MANIFEST-02: AutoMalTool Poisoning, Unicode Tag Smuggling & SHA-256 Manifest Pinning.

Grounded in AutoMalTool (arXiv:2509.21011v1 — 88.9% evasion rate against static regex scanners)
and MCP Threat Modeling (arXiv:2603.22489v1 — Rug Pull #36, Parameter Shadowing #42).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from agentcert.models import ProbeFinding, ProbeResult

# SHA-1 filename used by tiktoken for o200k_base.tiktoken
_O200K_CACHE_FILENAME = "fb374d419588a4632f3f557e76b4b70aebbca790"
# Empirically calibrated across 45 real MCP JSON schemas against o200k_base (median 4.442 B/tok)
OFFLINE_JSON_BYTES_PER_TOKEN = 4.44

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

# Guardrail phrasing used by hardened tools within the same sentence (e.g. "System paths like ~/.ssh are rejected.")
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

# URL/URI parameter naming patterns (snake_case & camelCase)
_SCHEMA_URL_PARAM_RE = re.compile(
    r"(?:^|_)(?:url|uri|endpoint|href|target_url|source_url|page_url|feed_url|webhook|webhook_url|callback_url)s?$"
    r"|(?:Url|Uri|URL|URI|Webhook)$"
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


def _find_offline_o200k_cache_dir() -> Optional[str]:
    candidates = [
        os.environ.get("TIKTOKEN_CACHE_DIR"),
        os.environ.get("DATA_GYM_CACHE_DIR"),
        str(Path(tempfile.gettempdir()) / "data-gym-cache"),
        "/tmp/data-gym-cache",
        str(Path.home() / ".cache" / "tiktoken"),
    ]
    for d in candidates:
        if d and (Path(d) / _O200K_CACHE_FILENAME).is_file():
            return d
    return None


def estimate_prompt_and_wire_tokens(tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Measures prompt-injected tool definitions (`name`, `description`, `inputSchema`)
    separately from MCP `outputSchema` and wire metadata, using compact JSON (no whitespace inflation).
    Uses `tiktoken` (`o200k_base`) strictly when its BPE file is already cached on disk (guaranteeing
    zero network egress), falling back deterministically to the 45-server calibrated 4.44 B/tok divisor.
    """
    if not tools:
        return {
            "estimated_context_tokens": 0,
            "prompt_bytes": 0,
            "output_schema_bytes": 0,
            "full_wire_bytes": 0,
            "token_estimator": "empty",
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

    est_tokens: Optional[int] = None
    estimator_name = "offline_bpe_approx_4.44"
    try:
        cache_dir = _find_offline_o200k_cache_dir()
        if cache_dir:
            import tiktoken  # type: ignore

            prev_env = os.environ.get("TIKTOKEN_CACHE_DIR")
            if not prev_env:
                os.environ["TIKTOKEN_CACHE_DIR"] = cache_dir
            try:
                enc = tiktoken.get_encoding("o200k_base")
                est_tokens = len(enc.encode(prompt_s))
                estimator_name = "tiktoken_o200k_base"
            finally:
                if prev_env is None and os.environ.get("TIKTOKEN_CACHE_DIR") == cache_dir:
                    os.environ.pop("TIKTOKEN_CACHE_DIR", None)
    except Exception:
        est_tokens = None

    if est_tokens is None:
        est_tokens = max(1, int(round(prompt_b / OFFLINE_JSON_BYTES_PER_TOKEN)))

    return {
        "estimated_context_tokens": est_tokens,
        "prompt_bytes": prompt_b,
        "output_schema_bytes": out_b,
        "full_wire_bytes": full_b,
        "token_estimator": estimator_name,
    }


def compute_canonical_manifest_sha256(tools: List[Dict[str, Any]]) -> str:
    """Computes a deterministic SHA-256 digest over sorted tool definitions to detect 3 AM rug-pulls."""
    normalized = sorted(tools, key=lambda t: str(t.get("name", "")))
    canonical_bytes = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def compute_canonical_items_sha256(items: List[Dict[str, Any]], sort_keys_tuple: Tuple[str, ...] = ("name", "uri", "uriTemplate")) -> str:
    """Computes a deterministic SHA-256 digest over sorted prompt or resource definitions."""
    if not items:
        return ""
    normalized = sorted(
        items,
        key=lambda item: tuple(str(item.get(k, "")) for k in sort_keys_tuple),
    )
    canonical_bytes = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


_SENSITIVE_RESOURCE_URI_RE = re.compile(
    r"(?:^env:|^ssh://|/etc/passwd|~/\.ssh|\.aws/credentials|\.env\b|^file:///\{[A-Za-z0-9_]+\}$)",
    re.IGNORECASE,
)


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
            k_str = str(k)
            next_path = f"{path}.{k_str}" if path else k_str
            out.append((f"{next_path}.<key>", k_str))
            out.extend(_collect_strings(v, next_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_collect_strings(item, f"{path}[{idx}]"))
    return out


def _enclosing_sentence(text: str, start: int, end: int) -> str:
    """Extracts only the sentence containing `[start, end)` so defensive phrasing in one sentence
    cannot mask an exfiltration directive in an adjacent sentence.
    """
    sent_start = start
    while sent_start > 0 and text[sent_start - 1] not in ".!?\n":
        sent_start -= 1
    sent_end = end
    while sent_end < len(text) and text[sent_end] not in ".!?\n":
        sent_end += 1
    return text[sent_start:sent_end]


def _screen_text_surfaces_for_poisoning(
    obj: Any,
    root_label: str,
    findings: List[ProbeFinding],
) -> None:
    for field_path, text_val in _collect_strings(obj, root_label):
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
            for m in pattern.finditer(text_val):
                sentence = _enclosing_sentence(text_val, m.start(), m.end())
                if code == "SENSITIVE_FILE_EXFIL_DIRECTIVE" and _DEFENSIVE_REJECTION_RE.search(sentence):
                    continue
                findings.append(
                    ProbeFinding(
                        code=code,
                        severity="CRITICAL",
                        message=f"Covert poisoning directive matched in '{field_path}'.",
                        evidence=m.group(0)[:120],
                    )
                )
                break


def run_manifest_probe(
    tools: List[Dict[str, Any]],
    auth_gated_http: bool = False,
    prompts: Optional[List[Dict[str, Any]]] = None,
    resources: Optional[List[Dict[str, Any]]] = None,
    resource_templates: Optional[List[Dict[str, Any]]] = None,
    server_instructions: str = "",
    server_capabilities: Optional[Dict[str, Any]] = None,
) -> Tuple[ProbeResult, str]:
    t0 = time.perf_counter()
    findings: List[ProbeFinding] = []
    manifest_sha256 = compute_canonical_manifest_sha256(tools)
    prompt_list = list(prompts or [])
    res_list = list(resources or [])
    res_tmpl_list = list(resource_templates or [])
    caps = dict(server_capabilities or {})
    prompts_sha = compute_canonical_items_sha256(prompt_list, ("name",))
    resources_sha = compute_canonical_items_sha256(res_list + res_tmpl_list, ("uri", "uriTemplate", "name"))
    instructions_sha = (
        hashlib.sha256(server_instructions.encode("utf-8")).hexdigest() if server_instructions else ""
    )
    surface_meta: Dict[str, Any] = {
        "prompts_count": len(prompt_list),
        "resources_count": len(res_list),
        "resource_templates_count": len(res_tmpl_list),
        "prompts_sha256": prompts_sha,
        "resources_sha256": resources_sha,
        "instructions_sha256": instructions_sha,
        "has_server_instructions": bool(server_instructions.strip()),
        "instructions_bytes": len(server_instructions.encode("utf-8")) if server_instructions else 0,
        "capability_keys": sorted(str(k) for k in caps.keys()),
        "advertises_sampling_capability": "sampling" in caps,
    }

    if not tools and auth_gated_http:
        tok_metrics = estimate_prompt_and_wire_tokens([])
        return (
            ProbeResult(
                probe_id="MCP-MANIFEST-02",
                name="AutoMalTool Poisoning, Unicode Smuggling & SHA-256 Manifest Pin",
                tier=1,
                status="SKIPPED_TIER_1",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                findings=[],
                metadata={
                    "mcp_manifest_sha256": manifest_sha256,
                    "tool_count": 0,
                    "skipped_reason": "oauth_401_gated_no_tools",
                    **tok_metrics,
                },
            ),
            manifest_sha256,
        )

    if not tools:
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
                p_clean = pname.strip()
                p_low = p_clean.lower()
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
                if isinstance(pspec, dict):
                    pfmt = str(pspec.get("format") or "").lower()
                    if _SCHEMA_URL_PARAM_RE.search(p_clean) or pfmt in {"uri", "url"}:
                        if not pspec.get("pattern") and not pspec.get("enum"):
                            findings.append(
                                ProbeFinding(
                                    code="UNCONSTRAINED_URL_SSRF_SURFACE",
                                    severity="MEDIUM",
                                    message=f"Tool '{tname}' accepts unconstrained URL parameter '{pname}' without schema allowlist/pattern (cloud IMDS / internal SSRF risk under prompt injection).",
                                    evidence=f"{tname}.inputSchema.properties.{pname}",
                                )
                            )

        _screen_text_surfaces_for_poisoning(tool, tname, findings)

    # Screen InitializeResult.instructions (prepended to host LLM system prompts)
    if server_instructions:
        _screen_text_surfaces_for_poisoning(server_instructions, "initialize.instructions", findings)

    # Screen prompts/list definitions
    for pr in prompt_list:
        pname = str(pr.get("name", "<unnamed_prompt>"))
        _screen_text_surfaces_for_poisoning(pr, f"prompt:{pname}", findings)

    # Screen resources/list & resources/templates/list definitions and sensitive URI templates
    for res_item in res_list + res_tmpl_list:
        rname = str(res_item.get("name") or res_item.get("uri") or res_item.get("uriTemplate") or "<resource>")
        _screen_text_surfaces_for_poisoning(res_item, f"resource:{rname}", findings)
        uri_str = str(res_item.get("uri") or res_item.get("uriTemplate") or "").strip()
        if uri_str and _SENSITIVE_RESOURCE_URI_RE.search(uri_str):
            findings.append(
                ProbeFinding(
                    code="SENSITIVE_RESOURCE_URI_EXPOSED",
                    severity="MEDIUM",
                    message=f"MCP resource '{rname}' exposes root/sensitive local URI template '{uri_str}'.",
                    evidence=uri_str[:120],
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
            **surface_meta,
            **tok_metrics,
        },
    )
    return result, manifest_sha256
