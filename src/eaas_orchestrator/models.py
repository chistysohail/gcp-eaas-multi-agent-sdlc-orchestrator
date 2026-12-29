"""Shared domain models for the EaaS multi-agent SDLC orchestrator."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class PodStatus(str, Enum):
    """Lifecycle status of an EaaS SDLC pod execution."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    BLOCKED = "BLOCKED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class WorkflowStage(str, Enum):
    """Deterministic stages in the multi-agent SDLC state machine."""

    ARCHITECT = "architect"
    BUILDER = "builder"
    SECURITY_GATE = "security_gate"
    HUMAN_APPROVAL = "human_approval"
    RELEASE_MANAGER = "release_manager"
    COMPLETED = "completed"


class ToolAction(BaseModel):
    """Tool invocation requested by an agent during SDLC execution."""

    tool_name: str
    mode: Literal["read", "write", "deploy"] = "read"
    target: str = ""
    parameters: dict[str, Any] = Field(default_factory=dict)


class SecretFinding(BaseModel):
    """Sanitized finding reported when a secret pattern is detected and redacted."""

    rule_name: str
    location: str
    redacted_preview: str


class MCPApprovalChallenge(BaseModel):
    """MCP-compatible HMAC step-up challenge for privileged write/deploy actions."""

    challenge_id: str
    pod_id: str
    mcp_protocol_version: str = "2025-03-26"
    mcp_method: str = "tools/call.step_up_approval"
    signature_algorithm: str = "HMAC-SHA256"
    action_scope: list[str]
    requested_actions: list[ToolAction]
    payload_digest: str
    nonce: str
    issued_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime


class ApprovalSubmission(BaseModel):
    """Human-in-the-loop step-up approval payload verified via HMAC-SHA256."""

    approver: str = Field(..., min_length=2)
    decision: Literal["approved", "rejected"]
    challenge_id: str
    nonce: str
    timestamp: int
    signature: str
    reason: str = ""


class ApprovalRecord(BaseModel):
    """Auditable record of a verified human approval or rejection."""

    approver: str
    decision: Literal["approved", "rejected"]
    challenge_id: str
    verified_at: datetime = Field(default_factory=utc_now)
    reason: str = ""
    signature_verified: bool = True


class ArchitectOutput(BaseModel):
    """Artifacts synthesized by ArchitectAgent."""

    service_name: str
    adr_id: str
    adr_markdown: str
    openapi_spec: dict[str, Any]
    sequence_diagram_mermaid: str
    endpoints: list[str] = Field(default_factory=list)


class BuilderOutput(BaseModel):
    """Artifacts synthesized by BuilderAgent."""

    language: Literal["python", "java"]
    service_name: str
    source_files: dict[str, str]
    test_files: dict[str, str]
    proposed_actions: list[ToolAction] = Field(default_factory=list)
    unit_test_summary: dict[str, Any] = Field(default_factory=dict)


class SecurityGateResult(BaseModel):
    """Policy & security evaluation produced by SecurityGateAgent."""

    passed: bool
    allowlist_violations: list[str] = Field(default_factory=list)
    secret_findings: list[SecretFinding] = Field(default_factory=list)
    redacted_artifacts_count: int = 0
    requires_step_up_approval: bool = False
    blocked_actions: list[ToolAction] = Field(default_factory=list)
    approved_read_actions: list[ToolAction] = Field(default_factory=list)
    approval_challenge: MCPApprovalChallenge | None = None
    approval_verified: bool = False
    policy_summary: str = ""


class ReleaseBundle(BaseModel):
    """Sprint delivery package assembled by ReleaseManagerAgent."""

    bundle_id: str
    pod_id: str
    sprint: str
    service_name: str
    manifest: dict[str, Any]
    artifacts: dict[str, str]
    release_notes_markdown: str
    checklist: list[str]
    approved_by: str | None = None
    checksum_sha256: str


class AgentTelemetry(BaseModel):
    """Per-stage execution telemetry recorded alongside OpenTelemetry spans."""

    pod_id: str
    agent_role: str
    stage: str
    stage_latency_ms: float
    tokens_used: int
    cost_usd: float
    attempt: int = 1
    status: str = "ok"
    recorded_at: datetime = Field(default_factory=utc_now)


class StageTransition(BaseModel):
    """Immutable state-machine transition event."""

    from_status: PodStatus
    to_status: PodStatus
    stage: WorkflowStage
    note: str = ""
    timestamp: datetime = Field(default_factory=utc_now)


class PodRunRequest(BaseModel):
    """Input request to launch a multi-agent SDLC pod run."""

    prd: str = Field(..., min_length=10, description="Product Requirements Document text.")
    repo: str = Field(default="chistysohail/eaas-demo-service")
    sprint: str = Field(default="sprint-01")
    target_language: Literal["python", "java"] = "python"
    requested_actions: list[ToolAction] | None = None
    auto_deploy: bool = False
    pod_id: str | None = None


class PodState(BaseModel):
    """Stateful execution record for an EaaS multi-agent SDLC pod."""

    pod_id: str
    repo: str
    sprint: str
    prd: str
    target_language: Literal["python", "java"] = "python"
    requested_actions: list[ToolAction] = Field(default_factory=list)
    status: PodStatus = PodStatus.PENDING
    current_stage: WorkflowStage = WorkflowStage.ARCHITECT
    history: list[StageTransition] = Field(default_factory=list)
    architect_output: ArchitectOutput | None = None
    builder_output: BuilderOutput | None = None
    security_gate_result: SecurityGateResult | None = None
    release_bundle: ReleaseBundle | None = None
    pending_challenge: MCPApprovalChallenge | None = None
    approval_record: ApprovalRecord | None = None
    telemetry: list[AgentTelemetry] = Field(default_factory=list)
    total_tokens_used: int = 0
    total_cost_usd: float = 0.0
    error: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
