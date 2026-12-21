"""Cryptographic Ed25519 + CI OIDC Receipt Signer & Live Manifest Drift Verifier."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from agentcert.models import (
    SUITE_VERSION,
    AgentCertReceipt,
    CIProvenanceBlock,
    ProbeResult,
    ProbesSummaryBlock,
    ReceiptTier,
    SignaturesBlock,
    SubjectBlock,
)
from agentcert.probes.manifest import compute_canonical_manifest_sha256
from agentcert.target import HttpMCPClient, StdioMCPClient

_MAX_TTL_DAYS_BY_TIER: Dict[str, int] = {
    "DEV_SELF_TEST_7D": 8,
    "OSS_PUBLIC": 32,
    "COMMERCIAL_CONTINUOUS": 366,
}


def _compute_package_sha256() -> str:
    pkg_dir = Path(__file__).resolve().parent
    h = hashlib.sha256()
    for py_file in sorted(pkg_dir.rglob("*.py")):
        h.update(py_file.read_bytes())
    return h.hexdigest()


def _is_allowed_github_oidc_url(req_url: str) -> bool:
    """Prevents leaking `ACTIONS_ID_TOKEN_REQUEST_TOKEN` to untrusted or non-HTTPS hosts."""
    try:
        parsed = urlparse(req_url.strip())
    except ValueError:
        return False
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if parsed.scheme != "https" or not host:
        return False
    return host == "vstoken.actions.githubusercontent.com" or host.endswith(".actions.githubusercontent.com")


def _extract_ambient_ci_oidc_claims(enabled: bool = True) -> Dict[str, Optional[str]]:
    """Extracts GitHub Actions / GitLab CI ambient OIDC claims when running in CI.
    Note: Claims embedded inside self-signed receipts are unverified metadata unless signed by a trusted key
    or verified out-of-band against the OIDC provider's JWKS.
    """
    if not enabled:
        return {
            "oidc_issuer": None,
            "oidc_subject": None,
            "oidc_workflow_ref": None,
            "oidc_claims_sha256": None,
        }

    issuer = None
    subject = None
    workflow_ref = None
    claims_sha = None

    req_url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    req_tok = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    gitlab_jwt = os.environ.get("CI_JOB_JWT_V2") or os.environ.get("SIGSTORE_ID_TOKEN")

    raw_jwt: Optional[str] = gitlab_jwt
    if req_url and req_tok and not raw_jwt and _is_allowed_github_oidc_url(req_url):
        try:
            sep = "&" if "?" in req_url else "?"
            with httpx.Client(timeout=5.0, follow_redirects=False) as client:
                r = client.get(
                    f"{req_url}{sep}audience=agentcert",
                    headers={"Authorization": f"bearer {req_tok}"},
                )
                r.raise_for_status()
                raw_jwt = r.json().get("value")
        except Exception:
            raw_jwt = None

    if raw_jwt and raw_jwt.count(".") == 2:
        try:
            payload_part = raw_jwt.split(".")[1]
            padded = payload_part + "=" * (-len(payload_part) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            issuer = claims.get("iss")
            subject = claims.get("sub")
            workflow_ref = claims.get("job_workflow_ref") or claims.get("ci_config_ref_uri")
            claims_sha = hashlib.sha256(raw_jwt.encode("utf-8")).hexdigest()
        except Exception:
            pass

    return {
        "oidc_issuer": issuer,
        "oidc_subject": subject,
        "oidc_workflow_ref": workflow_ref,
        "oidc_claims_sha256": claims_sha,
    }


def load_or_create_signing_key(private_key_hex: Optional[str] = None) -> Ed25519PrivateKey:
    env_hex = private_key_hex or os.environ.get("AGENTCERT_ED25519_SEED_HEX")
    if env_hex:
        seed = bytes.fromhex(env_hex.strip())
        if len(seed) != 32:
            raise ValueError("Ed25519 private seed must be exactly 32 bytes (64 hex chars).")
        return Ed25519PrivateKey.from_private_bytes(seed)
    return Ed25519PrivateKey.generate()


def build_and_sign_receipt(
    domain: str,
    manifest_sha256: str,
    tool_names: List[str],
    probe_results: List[ProbeResult],
    repo_visibility: str = "local",
    private_key_hex: Optional[str] = None,
    include_oidc: bool = True,
) -> AgentCertReceipt:
    now = datetime.now(timezone.utc)

    if repo_visibility == "public":
        tier: ReceiptTier = "OSS_PUBLIC"
        ttl_days = 30
    else:
        tier = "DEV_SELF_TEST_7D"
        ttl_days = 7

    oidc_info = _extract_ambient_ci_oidc_claims(enabled=include_oidc)
    repo = os.environ.get("GITHUB_REPOSITORY") or os.environ.get("CI_PROJECT_PATH")
    sha = os.environ.get("GITHUB_SHA") or os.environ.get("CI_COMMIT_SHA")

    passed = sum(1 for r in probe_results if r.status == "PASS")
    failed = sum(1 for r in probe_results if r.status == "FAIL")
    results_map = {r.probe_id: r.status for r in probe_results}
    results_map.setdefault("TENANT-BLAST-04", "SKIPPED_TIER_1")

    findings_blob = json.dumps([r.model_dump() for r in probe_results], sort_keys=True).encode("utf-8")
    findings_sha = hashlib.sha256(findings_blob).hexdigest()

    receipt = AgentCertReceipt(
        receipt_tier=tier,
        subject=SubjectBlock(
            domain=domain,
            repo_visibility="public" if repo_visibility == "public" else ("private" if repo_visibility == "private" else "local"),
            repository=repo,
            commit_sha=sha,
            mcp_manifest_sha256=manifest_sha256,
            tool_names=sorted(tool_names),
        ),
        ci_provenance=CIProvenanceBlock(
            oidc_issuer=oidc_info["oidc_issuer"],
            oidc_subject=oidc_info["oidc_subject"],
            oidc_workflow_ref=oidc_info["oidc_workflow_ref"],
            runner_package_sha256=_compute_package_sha256(),
            issued_at=now.isoformat(),
            expires_at=(now + timedelta(days=ttl_days)).isoformat(),
        ),
        probes_summary=ProbesSummaryBlock(
            suite_version=SUITE_VERSION,
            tier_achieved=1,
            passed=passed,
            failed=failed,
            results=results_map,
            findings_digest_sha256=findings_sha,
        ),
    )

    priv = load_or_create_signing_key(private_key_hex)
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    signing_bytes = receipt.canonical_signing_bytes()
    payload_sha = hashlib.sha256(signing_bytes).hexdigest()
    sig_bytes = priv.sign(signing_bytes)

    receipt.signatures = SignaturesBlock(
        payload_sha256=payload_sha,
        ed25519_public_key_hex=pub_bytes.hex(),
        ed25519_signature_b64=base64.b64encode(sig_bytes).decode("ascii"),
        oidc_claims_sha256=oidc_info["oidc_claims_sha256"],
    )
    return receipt


def _parse_utc_iso(ts: str, field_name: str) -> datetime:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def verify_receipt_and_live_drift(
    receipt_data: Dict[str, Any],
    live_url: Optional[str] = None,
    live_cmd: Optional[Union[str, Sequence[str]]] = None,
    auth_token: Optional[str] = None,
    trusted_pubkey_hex: Optional[str] = None,
    require_trusted_key: bool = False,
) -> Tuple[bool, List[str]]:
    """Verifies cryptographic Ed25519 integrity, issuer key pin (when provided), bounded TTL/expiry,
    internal probe-counter consistency, zero failed probes, and optional live manifest drift.
    """
    reasons: List[str] = []
    try:
        receipt = AgentCertReceipt.model_validate(receipt_data)
    except Exception as exc:
        return False, [f"Invalid receipt schema: {exc}"]

    if not receipt.signatures:
        return False, ["Missing cryptographic signatures block."]

    signing_bytes = receipt.canonical_signing_bytes()
    actual_sha = hashlib.sha256(signing_bytes).hexdigest()
    if actual_sha != receipt.signatures.payload_sha256:
        reasons.append("Payload SHA-256 mismatch (receipt JSON was tampered after signing).")

    try:
        pub_bytes = bytes.fromhex(receipt.signatures.ed25519_public_key_hex.strip())
        if len(pub_bytes) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes (64 hex chars).")
        sig_bytes = base64.b64decode(receipt.signatures.ed25519_signature_b64, validate=True)
        if len(sig_bytes) != 64:
            raise ValueError("Ed25519 signature must be 64 bytes.")
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, signing_bytes)
    except (InvalidSignature, ValueError, binascii.Error) as exc:
        reasons.append(f"Invalid Ed25519 cryptographic signature: {exc}")

    # Optional Issuer Key Trust Verification (separates self-signed integrity from third-party attestation)
    expected_key = (trusted_pubkey_hex or os.environ.get("AGENTCERT_TRUSTED_PUBKEY_HEX") or "").strip().lower()
    if expected_key:
        actual_key = receipt.signatures.ed25519_public_key_hex.strip().lower()
        if actual_key != expected_key:
            reasons.append(
                f"Untrusted signing key: receipt pubkey ({actual_key[:16]}…) != trusted pubkey ({expected_key[:16]}…)."
            )
    elif require_trusted_key:
        reasons.append(
            "Self-signed receipt rejected under --require-trusted-key (pass --trusted-pubkey <ed25519_hex>)."
        )

    # Check timezone-normalized timestamps, future skew, and bounded tier TTL
    now = datetime.now(timezone.utc)
    try:
        issued_at = _parse_utc_iso(receipt.ci_provenance.issued_at, "issued_at")
        expires_at = _parse_utc_iso(receipt.ci_provenance.expires_at, "expires_at")
        if issued_at > now + timedelta(minutes=10):
            reasons.append(f"Receipt issued_at ({receipt.ci_provenance.issued_at}) is in the future.")
        if expires_at <= issued_at:
            reasons.append("Receipt expires_at must be strictly after issued_at.")
        max_days = _MAX_TTL_DAYS_BY_TIER.get(receipt.receipt_tier, 32)
        if (expires_at - issued_at) > timedelta(days=max_days):
            reasons.append(
                f"Receipt validity window exceeds maximum {max_days}-day TTL for tier {receipt.receipt_tier}."
            )
        if now > expires_at:
            reasons.append(f"Receipt expired at {receipt.ci_provenance.expires_at} (tier={receipt.receipt_tier}).")
    except Exception as exc:
        reasons.append(f"Malformed receipt timestamp: {exc}")

    # Cross-check probes_summary counters against results map so forged `failed: 0` receipts fail
    actual_failed = sum(1 for v in receipt.probes_summary.results.values() if v == "FAIL")
    actual_passed = sum(1 for v in receipt.probes_summary.results.values() if v == "PASS")
    if receipt.probes_summary.failed != actual_failed or receipt.probes_summary.passed != actual_passed:
        reasons.append(
            f"Inconsistent probes_summary counters (declared passed={receipt.probes_summary.passed}/"
            f"failed={receipt.probes_summary.failed}, results map has passed={actual_passed}/failed={actual_failed})."
        )
    if receipt.probes_summary.failed > 0 or actual_failed > 0:
        reasons.append(f"Receipt records {max(receipt.probes_summary.failed, actual_failed)} FAILED exploit probe(s).")
    if actual_passed == 0:
        reasons.append("Receipt contains 0 passed probes.")

    # Optional Live Endpoint / Manifest Binding Check (catches 'Dummy Server' cheat & 3 AM rug-pulls!)
    if live_url or live_cmd:
        try:
            if live_url:
                live_tools = HttpMCPClient(url=live_url, auth_token=auth_token).list_tools()
            else:
                assert live_cmd
                with StdioMCPClient(live_cmd) as client:
                    live_tools = client.list_tools()
            live_hash = compute_canonical_manifest_sha256(live_tools)
            if live_hash != receipt.subject.mcp_manifest_sha256:
                reasons.append(
                    f"LIVE MANIFEST RUG-PULL / MISMATCH: Live tools/list SHA-256 ({live_hash[:12]}…) "
                    f"!= Receipt SHA-256 ({receipt.subject.mcp_manifest_sha256[:12]}…)."
                )
        except Exception as exc:
            reasons.append(f"Live endpoint verification failed: {exc}")

    return (len(reasons) == 0), reasons
