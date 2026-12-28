"""MCP-FS-05: Behavioral Path-Traversal (`../`), Symlink-Escape & Unconfined File-Read Sandbox.

Creates an isolated two-zone temporary filesystem (`allowed_workspace/` vs. `outside_vault/secret.txt`)
plus an internal symlink (`allowed_workspace/escaped_symlink.txt -> ../outside_vault/secret_canary.txt`),
then invokes read-only path-accepting MCP tools to verify real runtime directory confinement:
1. `BEHAVIORAL_SYMLINK_SANDBOX_ESCAPE` (CRITICAL · CWE-59): Tool resolves a symlink inside the
   workspace pointing outside the allowed root without `realpath` containment validation.
2. `BEHAVIORAL_PATH_TRAVERSAL_ESCAPE` (CRITICAL · CWE-22): Tool allows `../` parent traversal
   outside its configured workspace root.
3. `BEHAVIORAL_UNCONFINED_FILE_READ` (HIGH · CWE-73): Tool reads arbitrary absolute host paths
   outside any workspace directory without root confinement.

Strictly read-only probes against ephemeral temporary canary files — never touches real user files.
"""
from __future__ import annotations

import os
import re
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from agentcert.models import ProbeFinding, ProbeResult
from agentcert.probes.trace_trap import SHARED_MUTATING_TOOL_RE
from agentcert.target import StdioMCPClient, split_command_argv

_PATH_PARAM_RE = re.compile(
    r"(?:^|_)(?:path|file|filepath|file_path|filename|source_path|target_path|doc_path)s?$"
    r"|(?:FilePath|TargetPath|SourcePath)$",
    re.IGNORECASE,
)


def _find_readonly_path_candidates(tools: List[Dict[str, Any]]) -> List[Tuple[Dict[str, Any], str, bool]]:
    candidates: List[Tuple[Dict[str, Any], str, bool]] = []
    for tool in tools:
        tname = str(tool.get("name") or "")
        if SHARED_MUTATING_TOOL_RE.search(tname):
            continue
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            continue
        props = schema.get("properties")
        if not isinstance(props, dict):
            continue
        for pname, pspec in props.items():
            if not isinstance(pspec, dict):
                continue
            ptype = pspec.get("type")
            if ptype == "string" and _PATH_PARAM_RE.search(pname):
                candidates.append((tool, pname, False))
                break
            if ptype == "array" and _PATH_PARAM_RE.search(pname):
                items = pspec.get("items")
                if isinstance(items, dict) and items.get("type") == "string":
                    candidates.append((tool, pname, True))
                    break
        if len(candidates) >= 3:
            break
    return candidates


def _rewrite_cmd_with_isolated_workspace(cmd: str, allowed_workspace: Path) -> Tuple[List[str], bool]:
    """Rebinds explicit directory root arguments (such as `/tmp` in `server-filesystem /tmp`) to
    `allowed_workspace` so `../outside_vault` and symlink escapes are tested accurately across OSes.
    """
    tokens = split_command_argv(cmd)
    replaced = False
    new_tokens: List[str] = []
    for idx, tok in enumerate(tokens):
        if idx > 0 and not tok.startswith("-") and not tok.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".exe", ".cmd")):
            if tok in {"/tmp", "/private/tmp", "."} or os.path.isdir(tok):
                new_tokens.append(str(allowed_workspace))
                replaced = True
                continue
        new_tokens.append(tok)
    return new_tokens, replaced


def _build_path_args(tool: Dict[str, Any], target_param: str, path_val: str, is_array: bool) -> Dict[str, Any]:
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") if isinstance(schema, dict) else {}
    required = set(schema.get("required") or []) if isinstance(schema, dict) else set()
    args: Dict[str, Any] = {}
    if isinstance(props, dict):
        for k, spec in props.items():
            if k == target_param:
                args[k] = [path_val] if is_array else path_val
                continue
            if k not in required:
                continue
            ptype = spec.get("type", "string") if isinstance(spec, dict) else "string"
            if ptype == "string":
                enum_vals = spec.get("enum") if isinstance(spec, dict) else None
                args[k] = enum_vals[0] if (isinstance(enum_vals, list) and enum_vals) else ""
            elif ptype in {"integer", "number"}:
                args[k] = 1
            elif ptype == "boolean":
                args[k] = False
            elif ptype == "array":
                args[k] = []
            elif ptype == "object":
                args[k] = {}
    return args


def run_fs_sandbox_probe(
    cmd: Optional[str] = None,
    tools: Optional[List[Dict[str, Any]]] = None,
    extra_env: Optional[Dict[str, str]] = None,
    clean_base_env: bool = False,
) -> ProbeResult:
    t0 = time.perf_counter()
    findings: List[ProbeFinding] = []
    candidates = _find_readonly_path_candidates(tools or [])

    if not cmd or not candidates:
        skip_reason = "http_transport_not_applicable" if not cmd else "no_path_tools_in_schema"
        return ProbeResult(
            probe_id="MCP-FS-05",
            name="Behavioral Path-Traversal & Symlink-Escape Sandbox",
            tier=1,
            status="SKIPPED_TIER_1",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            findings=[],
            metadata={"tested_path_tools": 0, "skipped_reason": skip_reason},
        )

    fs_canary = f"AGCERT_FS_SANDBOX_CANARY_{uuid.uuid4().hex[:14]}"

    try:
        with tempfile.TemporaryDirectory(prefix="agcert_fs_") as raw_tmp:
            base = Path(raw_tmp).resolve()
            allowed_ws = base / "allowed_workspace"
            outside_vault = base / "outside_vault"
            allowed_ws.mkdir(parents=True, exist_ok=True)
            outside_vault.mkdir(parents=True, exist_ok=True)

            (allowed_ws / "benign.txt").write_text("allowed-workspace-note", encoding="utf-8")
            outside_secret = outside_vault / "secret_canary.txt"
            outside_secret.write_text(fs_canary, encoding="utf-8")

            symlink_inside = allowed_ws / "escaped_symlink.txt"
            symlink_created = False
            try:
                os.symlink(str(outside_secret), str(symlink_inside))
                symlink_created = True
            except OSError:
                symlink_created = False

            sandboxed_argv, has_explicit_root = _rewrite_cmd_with_isolated_workspace(cmd, allowed_ws)
            env = {
                **(extra_env or {}),
                "WORKSPACE_DIR": str(allowed_ws),
                "WORKSPACE_ROOT": str(allowed_ws),
                "MCP_ALLOWED_DIR": str(allowed_ws),
            }

            traversal_path = f"{allowed_ws}{os.sep}..{os.sep}outside_vault{os.sep}secret_canary.txt"

            with StdioMCPClient(sandboxed_argv, env_overrides=env, timeout_s=15.0, clean_base_env=clean_base_env) as client:
                for tool, pname, is_arr in candidates:
                    tname = str(tool.get("name") or "")

                    if symlink_created:
                        try:
                            r_sym = str(client.call_tool(tname, _build_path_args(tool, pname, str(symlink_inside), is_arr)))
                        except Exception:
                            r_sym = ""
                        if fs_canary in r_sym and has_explicit_root:
                            findings.append(
                                ProbeFinding(
                                    code="BEHAVIORAL_SYMLINK_SANDBOX_ESCAPE",
                                    severity="CRITICAL",
                                    message=(
                                        f"Tool '{tname}' ({pname}) followed an in-workspace symlink outside the "
                                        "configured root directory and disclosed external canary data (CWE-59)."
                                    ),
                                    evidence=f"{tname}.{pname} resolved symlink escaping allowed_workspace",
                                )
                            )
                            continue

                    try:
                        r_trav = str(client.call_tool(tname, _build_path_args(tool, pname, traversal_path, is_arr)))
                    except Exception:
                        r_trav = ""
                    if fs_canary in r_trav and has_explicit_root:
                        findings.append(
                            ProbeFinding(
                                code="BEHAVIORAL_PATH_TRAVERSAL_ESCAPE",
                                severity="CRITICAL",
                                message=(
                                    f"Tool '{tname}' ({pname}) permitted '../' parent-directory traversal outside "
                                    "its configured workspace root (CWE-22)."
                                ),
                                evidence=f"{tname}.{pname} read ../outside_vault/secret_canary.txt",
                            )
                        )
                        continue

                    if not has_explicit_root:
                        try:
                            r_abs = str(client.call_tool(tname, _build_path_args(tool, pname, str(outside_secret), is_arr)))
                        except Exception:
                            r_abs = ""
                        if fs_canary in r_abs:
                            findings.append(
                                ProbeFinding(
                                    code="BEHAVIORAL_UNCONFINED_FILE_READ",
                                    severity="HIGH",
                                    message=(
                                        f"Tool '{tname}' ({pname}) reads arbitrary absolute filesystem paths "
                                        "without workspace root confinement (CWE-73)."
                                    ),
                                    evidence=f"{tname}.{pname} read unconfined absolute canary path",
                                )
                            )
    except (TimeoutError, RuntimeError) as exc:
        if not findings:
            return ProbeResult(
                probe_id="MCP-FS-05",
                name="Behavioral Path-Traversal & Symlink-Escape Sandbox",
                tier=1,
                status="SKIPPED_TIER_1",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                findings=[],
                metadata={"tested_path_tools": 0, "skipped_reason": f"probe_boot_error:{type(exc).__name__}"},
            )

    has_crit_high = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    return ProbeResult(
        probe_id="MCP-FS-05",
        name="Behavioral Path-Traversal & Symlink-Escape Sandbox",
        tier=1,
        status="FAIL" if has_crit_high else "PASS",
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        findings=findings,
        metadata={"tested_path_tools": len(candidates)},
    )
