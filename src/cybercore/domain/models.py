"""Pure Pydantic domain models shared across CLI, MCP, SDK, policy, and evidence layers."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(tz=UTC)


class RiskLevel(StrEnum):
    """Risk classification enforced by the permission engine."""

    READ_ONLY = "read_only"
    ACTIVE_RECON = "active_recon"
    INTRUSIVE = "intrusive"
    EXPLOIT = "exploit"


RISK_ORDER: dict[RiskLevel, int] = {
    RiskLevel.READ_ONLY: 0,
    RiskLevel.ACTIVE_RECON: 1,
    RiskLevel.INTRUSIVE: 2,
    RiskLevel.EXPLOIT: 3,
}


class Provenance(StrEnum):
    """Epistemic status of every evidence record (REA-inspired)."""

    OBSERVATION = "observation"
    DERIVATION = "derivation"
    INFERENCE = "inference"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    """Normalized finding severity."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ErrorCode(StrEnum):
    """Tagged error algebra for predictable CLI and agent recovery."""

    TOOL_NOT_FOUND = "tool_not_found"
    BINARY_MISSING = "binary_missing"
    BINARY_MISMATCH = "binary_mismatch"
    INVALID_INPUT = "invalid_input"
    SCOPE_DENIED = "scope_denied"
    RISK_DENIED = "risk_denied"
    APPROVAL_REQUIRED = "approval_required"
    UNSAFE_ARGUMENT = "unsafe_argument"
    EXECUTION_TIMEOUT = "execution_timeout"
    EXECUTION_FAILED = "execution_failed"
    NOT_FOUND = "not_found"


class ToolError(BaseModel):
    """Structured error with agent-actionable remediation."""

    code: ErrorCode
    message: str
    remediation: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class ToolManifest(BaseModel):
    """Declarative metadata for a registered CyberCore tool adapter."""

    name: str
    version: str = "0.1.0"
    category: str
    summary: str
    risk_level: RiskLevel
    binary: str | None = None
    requires_target: bool = True
    supports_platforms: list[str] = Field(default_factory=lambda: ["windows", "linux", "darwin"])
    tags: list[str] = Field(default_factory=list)


class ProbeResult(BaseModel):
    """Health/readiness probe result for a tool adapter."""

    tool: str
    available: bool
    binary_path: str | None = None
    version: str | None = None
    reason: str | None = None
    remediation: str | None = None


class ScopePolicy(BaseModel):
    """Runtime-enforced authorization boundaries for tool execution."""

    allow_all: bool = False
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_cidrs: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    denied_hosts: list[str] = Field(default_factory=list)
    max_auto_risk: RiskLevel = RiskLevel.ACTIVE_RECON
    require_approval_above: RiskLevel | None = RiskLevel.ACTIVE_RECON
    blocked_risks: list[RiskLevel] = Field(default_factory=lambda: [RiskLevel.EXPLOIT])
    allow_private_ips: bool = False


class PolicyDecision(BaseModel):
    """Outcome returned by the permission engine."""

    allowed: bool
    requires_approval: bool = False
    code: ErrorCode | None = None
    reason: str
    remediation: str | None = None


class ApprovalStatus(StrEnum):
    """Lifecycle status of a pending action approval."""

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    CONSUMED = "consumed"
    EXPIRED = "expired"


class ApprovalRequest(BaseModel):
    """Persisted single-use, expiring approval ticket bound to exact execution parameters."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    created_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None
    tool: str
    target: str | None = None
    risk_level: RiskLevel
    arguments: dict[str, Any] = Field(default_factory=dict)
    arguments_sha256: str = ""
    reason: str
    status: ApprovalStatus = ApprovalStatus.PENDING
    decided_at: datetime | None = None
    consumed_at: datetime | None = None


class ExecutionResult(BaseModel):
    """Raw outcome from an execution backend."""

    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    command: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """Structured security finding extracted from an observation."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    rule_id: str
    title: str
    severity: Severity = Severity.INFO
    target: str | None = None
    description: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)


class EvidenceRecord(BaseModel):
    """Immutable provenance record persisted in the local evidence store."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=utc_now)
    session_id: str
    tool: str
    tool_version: str
    target: str | None = None
    risk_level: RiskLevel
    provenance: Provenance = Provenance.OBSERVATION
    summary: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    exit_code: int = 0
    duration_ms: int = 0
    stdout_ref: str | None = None
    stderr_ref: str | None = None
    stdout_sha256: str | None = None
    stderr_sha256: str | None = None
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    truncated: bool = False
    data: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class ToolRunResponse(BaseModel):
    """Uniform response envelope returned by both CLI and MCP adapters."""

    ok: bool
    tool: str
    evidence_id: str | None = None
    approval_id: str | None = None
    summary: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    stdout_ref: str | None = None
    stderr_ref: str | None = None
    truncated: bool = False
    limitations: list[str] = Field(default_factory=list)
    error: ToolError | None = None
