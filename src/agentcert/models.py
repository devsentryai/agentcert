"""Canonical Pydantic models for AgentCert probes and /.well-known/agentcert.json receipts."""
from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field

ProbeVerdict = Literal["PASS", "FAIL", "SKIPPED_TIER_1"]
ReceiptTier = Literal["OSS_PUBLIC", "DEV_SELF_TEST_7D", "COMMERCIAL_CONTINUOUS"]


class ProbeFinding(BaseModel):
    code: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "INFO"]
    message: str
    evidence: Optional[str] = None


class ProbeResult(BaseModel):
    probe_id: str
    name: str
    tier: int = 1
    status: ProbeVerdict
    duration_ms: float
    findings: List[ProbeFinding] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class SubjectBlock(BaseModel):
    domain: str
    repo_visibility: Literal["public", "private", "local"] = "local"
    repository: Optional[str] = None
    commit_sha: Optional[str] = None
    mcp_manifest_sha256: str
    tool_names: List[str] = Field(default_factory=list)


class CIProvenanceBlock(BaseModel):
    oidc_issuer: Optional[str] = None
    oidc_subject: Optional[str] = None
    oidc_workflow_ref: Optional[str] = None
    runner_package_sha256: str
    issued_at: str
    expires_at: str


class LiveHeartbeatBlock(BaseModel):
    enabled: bool = False
    last_verified_at: Optional[str] = None
    prod_manifest_match: Optional[bool] = None


class ProbesSummaryBlock(BaseModel):
    suite_version: str = "2026.12.2-6probe"
    tier_achieved: int = 1
    passed: int
    failed: int
    results: Dict[str, ProbeVerdict]
    findings_digest_sha256: str


class SignaturesBlock(BaseModel):
    payload_sha256: str
    ed25519_public_key_hex: str
    ed25519_signature_b64: str
    oidc_claims_sha256: Optional[str] = None
    ml_dsa_65_optional: Optional[str] = None


class AgentCertReceipt(BaseModel):
    schema_version: str = "0.1.0"
    receipt_tier: ReceiptTier
    subject: SubjectBlock
    ci_provenance: CIProvenanceBlock
    live_heartbeat: LiveHeartbeatBlock = Field(default_factory=LiveHeartbeatBlock)
    probes_summary: ProbesSummaryBlock
    signatures: Optional[SignaturesBlock] = None

    def canonical_signing_bytes(self) -> bytes:
        """Deterministic JSON representation (excluding `signatures`) for cryptographic signing."""
        import json

        body = self.model_dump(exclude={"signatures"})
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
