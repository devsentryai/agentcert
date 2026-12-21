"""Canonical Pydantic models for AgentCert probes and /.well-known/agentcert.json receipts."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

ProbeVerdict = Literal["PASS", "FAIL", "SKIPPED_TIER_1"]
ReceiptTier = Literal["OSS_PUBLIC", "DEV_SELF_TEST_7D", "COMMERCIAL_CONTINUOUS"]
SUITE_VERSION = "2026.12.3-7probe"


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
    model_config = ConfigDict(extra="forbid")

    domain: str
    repo_visibility: Literal["public", "private", "local"] = "local"
    repository: Optional[str] = None
    commit_sha: Optional[str] = None
    mcp_manifest_sha256: str
    tool_names: List[str] = Field(default_factory=list)


class CIProvenanceBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    oidc_issuer: Optional[str] = None
    oidc_subject: Optional[str] = None
    oidc_workflow_ref: Optional[str] = None
    runner_package_sha256: str
    issued_at: str
    expires_at: str


class LiveHeartbeatBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    last_verified_at: Optional[str] = None
    prod_manifest_match: Optional[bool] = None


class ProbesSummaryBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    suite_version: str = SUITE_VERSION
    tier_achieved: int = 1
    passed: int
    failed: int
    results: Dict[str, ProbeVerdict]
    findings_digest_sha256: str


class SignaturesBlock(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload_sha256: str
    ed25519_public_key_hex: str
    ed25519_signature_b64: str
    oidc_claims_sha256: Optional[str] = None
    ml_dsa_65_optional: Optional[str] = None


class AgentCertReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "0.1.0"
    receipt_tier: ReceiptTier
    subject: SubjectBlock
    ci_provenance: CIProvenanceBlock
    live_heartbeat: LiveHeartbeatBlock = Field(default_factory=LiveHeartbeatBlock)
    probes_summary: ProbesSummaryBlock
    signatures: Optional[SignaturesBlock] = None

    def canonical_signing_bytes(self) -> bytes:
        """Deterministic JSON representation (excluding `signatures`) for cryptographic signing."""
        body = self.model_dump(exclude={"signatures"})
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
