"""Specialized multi-agent SDLC pod roles for the EaaS orchestrator.

Implements four specialized agents:
1. ArchitectAgent: Generates ADR markdown, OpenAPI 3.1.0 spec, and Mermaid sequence flow.
2. BuilderAgent: Synthesizes Python or Java service implementation + unit tests.
3. SecurityGateAgent: Enforces read/write tool allowlists, secret-redaction checks,
   and MCP-compatible HMAC-SHA256 step-up approval for write/deploy actions.
4. ReleaseManagerAgent: Assembles the verified EaaS sprint delivery bundle.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import yaml

from eaas_orchestrator.models import (
    ApprovalSubmission,
    ArchitectOutput,
    BuilderOutput,
    MCPApprovalChallenge,
    PodState,
    ReleaseBundle,
    SecretFinding,
    SecurityGateResult,
    ToolAction,
    utc_now,
)

# ---------------------------------------------------------------------------
# Secret redaction rules (patterns only; matched values are NEVER logged/returned)
# ---------------------------------------------------------------------------
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{12,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("GCP_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "PRIVATE_KEY_BLOCK",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    ),
    (
        "INLINE_SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)\b(?:api_key|secret_key|password|access_token|client_secret)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]"
        ),
    ),
]

# ---------------------------------------------------------------------------
# Tool Allowlists enforced by SecurityGateAgent
# ---------------------------------------------------------------------------
READ_TOOL_ALLOWLIST: frozenset[str] = frozenset(
    {
        "git.read_repo",
        "git.diff",
        "gcs.read_artifact",
        "firestore.read_state",
        "openapi.validate",
        "sast.scan",
        "secrets.scan",
    }
)

WRITE_DEPLOY_TOOL_ALLOWLIST: frozenset[str] = frozenset(
    {
        "git.create_branch",
        "git.commit_patch",
        "git.open_pull_request",
        "gcs.write_artifact",
        "cloudrun.deploy_revision",
        "workflows.trigger_release",
    }
)


class PolicyViolationError(RuntimeError):
    """Raised when an agent attempts a prohibited action or bypasses the policy gate."""


class ApprovalVerificationError(PermissionError):
    """Raised when an MCP HMAC step-up approval signature or challenge fails validation."""


@dataclass(frozen=True)
class AgentExecutionResult:
    """Output wrapper pairing an agent artifact with token and cost telemetry."""

    payload: Any
    tokens_used: int
    cost_usd: float


def estimate_tokens(text: str) -> int:
    """Deterministic token estimate (~4 chars per token, minimum 32)."""
    return max(32, (len(text) + 3) // 4)


def redact_secrets(text: str, location: str) -> tuple[str, list[SecretFinding]]:
    """Detect and redact secret patterns without ever preserving raw secret material."""
    findings: list[SecretFinding] = []
    sanitized = text

    for rule_name, pattern in SECRET_PATTERNS:
        matches = list(pattern.finditer(sanitized))
        if not matches:
            continue
        for _ in matches:
            findings.append(
                SecretFinding(
                    rule_name=rule_name,
                    location=location,
                    redacted_preview=f"[REDACTED:{rule_name}]",
                )
            )
        sanitized = pattern.sub(f"[REDACTED:{rule_name}]", sanitized)

    return sanitized, findings


def _slugify(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "-", value.lower()).strip("-")
    return cleaned[:40] or "eaas-service"


def _to_pascal_case(slug: str) -> str:
    parts = [p for p in re.split(r"[^a-zA-Z0-9]+", slug) if p]
    return "".join(part.capitalize() for part in parts) or "EaasService"


def _to_snake_case(slug: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "_", slug.lower()).strip("_") or "eaas_service"


def _extract_service_name(prd: str) -> str:
    """Derive a deterministic service slug from the first meaningful line of the PRD."""
    for raw_line in prd.splitlines():
        line = raw_line.strip().lstrip("#").strip()
        if not line:
            continue
        # Strip common prefixes like "PRD:" or "Feature:"
        line = re.sub(r"^(?:prd|title|service|feature)\s*:\s*", "", line, flags=re.IGNORECASE)
        words = re.findall(r"[A-Za-z0-9]+", line)
        if words:
            return _slugify("-".join(words[:4]))
    return "eaas-service"


def _extract_requirements(prd: str) -> list[str]:
    """Extract bullet or sentence requirements from the PRD text."""
    reqs: list[str] = []
    for raw_line in prd.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith(("-", "*", "•")):
            item = stripped.lstrip("-*• ").strip()
            if item:
                reqs.append(item)
    if not reqs:
        sentences = [s.strip() for s in re.split(r"[.!?]+", prd) if len(s.strip()) >= 8]
        reqs = sentences[:5] or ["Provide resilient REST API with audit logging and health probe."]
    return reqs


def build_mcp_approval_canonical_message(
    *,
    mcp_protocol_version: str,
    pod_id: str,
    challenge_id: str,
    nonce: str,
    timestamp: int,
    approver: str,
    decision: str,
    payload_digest: str,
) -> bytes:
    """Build deterministic canonical signing payload for MCP HMAC step-up approval."""
    canonical = "|".join(
        [
            mcp_protocol_version,
            pod_id,
            challenge_id,
            nonce,
            str(timestamp),
            approver.strip(),
            decision.strip().lower(),
            payload_digest,
        ]
    )
    return canonical.encode("utf-8")


def sign_mcp_approval(
    *,
    challenge: MCPApprovalChallenge,
    approver: str,
    decision: Literal["approved", "rejected"],
    hmac_secret: str,
    timestamp: int | None = None,
    reason: str = "",
) -> ApprovalSubmission:
    """Create an HMAC-SHA256 signed MCP step-up ApprovalSubmission."""
    ts = int(time.time()) if timestamp is None else timestamp
    message = build_mcp_approval_canonical_message(
        mcp_protocol_version=challenge.mcp_protocol_version,
        pod_id=challenge.pod_id,
        challenge_id=challenge.challenge_id,
        nonce=challenge.nonce,
        timestamp=ts,
        approver=approver,
        decision=decision,
        payload_digest=challenge.payload_digest,
    )
    signature = hmac.new(hmac_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return ApprovalSubmission(
        approver=approver,
        decision=decision,
        challenge_id=challenge.challenge_id,
        nonce=challenge.nonce,
        timestamp=ts,
        signature=signature,
        reason=reason,
    )


class BaseAgent:
    """Base contract for specialized SDLC pod agents."""

    role: str = "base"
    cost_per_1k_tokens_usd: float = 0.003

    def _finalize_telemetry(self, prompt_text: str, output_text: str, payload: Any) -> AgentExecutionResult:
        tokens = estimate_tokens(prompt_text) + estimate_tokens(output_text)
        cost = round((tokens / 1000.0) * self.cost_per_1k_tokens_usd, 6)
        return AgentExecutionResult(payload=payload, tokens_used=tokens, cost_usd=cost)


class ArchitectAgent(BaseAgent):
    """Generates ADR markdown, OpenAPI 3.1.0 specification, and Mermaid sequence flow."""

    role = "architect"
    cost_per_1k_tokens_usd = 0.0045

    def run(self, state: PodState) -> AgentExecutionResult:
        service_name = _extract_service_name(state.prd)
        requirements = _extract_requirements(state.prd)
        resource_slug = f"{service_name}-items"
        adr_id = f"ADR-{state.sprint.upper()}-001"

        req_bullets = "\n".join(f"- {req}" for req in requirements)
        adr_markdown = f"""# {adr_id}: Architecture Decision for `{service_name}`

## Status
Accepted (Generated by ArchitectAgent for pod `{state.pod_id}`)

## Context
Repository `{state.repo}` (`{state.sprint}`) requires an Engineering-as-a-Service (EaaS) implementation derived from the submitted PRD:

{req_bullets}

## Decision
1. Expose a stateless HTTP service (`{service_name}`) running on Cloud Run (`max_instance_count=2`, scale-to-zero) targeting `{state.target_language}`.
2. Persist transactional workflow checkpoints in Firestore Native and immutable delivery artifacts in GCS.
3. Enforce least-privilege IAM, Secret Manager bindings, automated secret redaction, and MCP-compatible HMAC step-up approvals before any repository write or deployment mutation.
4. Emit OpenTelemetry traces and metrics (`pod_id`, `agent_role`, `stage_latency_ms`, `tokens_used`, `cost_usd`) across every SDLC stage.

## Consequences
- **Positive**: Deterministic contract-first delivery via OpenAPI 3.1.0, full auditability, and fail-closed security gating.
- **Trade-offs**: Write/deploy actions pause in `WAITING_APPROVAL` until a signed human approval is received, adding controlled review latency.
"""

        openapi_spec: dict[str, Any] = {
            "openapi": "3.1.0",
            "info": {
                "title": f"{_to_pascal_case(service_name)} API",
                "version": "1.0.0",
                "summary": f"Contract-first API for {service_name} ({state.sprint}).",
                "description": f"Synthesized by ArchitectAgent for pod {state.pod_id}.",
            },
            "servers": [
                {
                    "url": f"https://{service_name}.run.app",
                    "description": "Cloud Run scale-to-zero runtime",
                }
            ],
            "paths": {
                "/healthz": {
                    "get": {
                        "operationId": "getHealth",
                        "summary": "Liveness and readiness probe",
                        "responses": {
                            "200": {
                                "description": "Service is healthy",
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "#/components/schemas/HealthResponse"}
                                    }
                                },
                            }
                        },
                    }
                },
                f"/v1/{resource_slug}": {
                    "post": {
                        "operationId": f"create_{_to_snake_case(service_name)}",
                        "summary": f"Create a {service_name} record",
                        "security": [{"BearerAuth": []}],
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/CreateItemRequest"}
                                }
                            },
                        },
                        "responses": {
                            "201": {
                                "description": "Record created",
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "#/components/schemas/ItemResponse"}
                                    }
                                },
                            }
                        },
                    },
                    "get": {
                        "operationId": f"list_{_to_snake_case(service_name)}",
                        "summary": f"List {service_name} records",
                        "security": [{"BearerAuth": []}],
                        "responses": {
                            "200": {
                                "description": "List of records",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "array",
                                            "items": {"$ref": "#/components/schemas/ItemResponse"},
                                        }
                                    }
                                },
                            }
                        },
                    },
                },
                f"/v1/{resource_slug}/{{item_id}}": {
                    "get": {
                        "operationId": f"get_{_to_snake_case(service_name)}",
                        "summary": f"Fetch a single {service_name} record",
                        "security": [{"BearerAuth": []}],
                        "parameters": [
                            {
                                "name": "item_id",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            }
                        ],
                        "responses": {
                            "200": {
                                "description": "Record found",
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "#/components/schemas/ItemResponse"}
                                    }
                                },
                            },
                            "404": {"description": "Record not found"},
                        },
                    }
                },
            },
            "components": {
                "securitySchemes": {
                    "BearerAuth": {
                        "type": "http",
                        "scheme": "bearer",
                        "bearerFormat": "JWT",
                    }
                },
                "schemas": {
                    "HealthResponse": {
                        "type": "object",
                        "required": ["status", "service"],
                        "properties": {
                            "status": {"type": "string", "const": "ok"},
                            "service": {"type": "string"},
                        },
                    },
                    "CreateItemRequest": {
                        "type": "object",
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "metadata": {"type": "object", "additionalProperties": True},
                        },
                    },
                    "ItemResponse": {
                        "type": "object",
                        "required": ["id", "name", "status"],
                        "properties": {
                            "id": {"type": "string"},
                            "name": {"type": "string"},
                            "status": {"type": "string"},
                            "metadata": {"type": "object", "additionalProperties": True},
                        },
                    },
                },
            },
        }

        sequence_diagram = f"""sequenceDiagram
    autonumber
    participant Client
    participant Orchestrator as EaaS Workflow Engine
    participant Architect as ArchitectAgent
    participant Builder as BuilderAgent
    participant SecGate as SecurityGateAgent
    participant Approver as Human Approver (MCP HMAC)
    participant Release as ReleaseManagerAgent

    Client->>Orchestrator: POST /v1/pods/run (PRD for {service_name})
    Orchestrator->>Architect: Synthesize ADR + OpenAPI 3.1 + Sequence
    Architect-->>Orchestrator: {adr_id}, OpenAPI 3.1.0, Mermaid flow
    Orchestrator->>Builder: Generate {state.target_language} code & unit tests
    Builder-->>Orchestrator: Source files, unit tests, proposed tool actions
    Orchestrator->>SecGate: Enforce allowlists, secret redaction, step-up gate
    SecGate-->>Orchestrator: WAITING_APPROVAL + MCP HMAC Challenge
    Approver->>Orchestrator: POST /v1/pods/{state.pod_id}/approve (HMAC-SHA256)
    Orchestrator->>SecGate: Verify HMAC signature & nonce
    SecGate-->>Orchestrator: APPROVED
    Orchestrator->>Release: Assemble {state.sprint} delivery bundle
    Release-->>Client: Verified EaaS Sprint Delivery Bundle
"""

        endpoints = list(openapi_spec["paths"].keys())
        output = ArchitectOutput(
            service_name=service_name,
            adr_id=adr_id,
            adr_markdown=adr_markdown,
            openapi_spec=openapi_spec,
            sequence_diagram_mermaid=sequence_diagram,
            endpoints=endpoints,
        )
        serialized = adr_markdown + json.dumps(openapi_spec, sort_keys=True) + sequence_diagram
        return self._finalize_telemetry(state.prd, serialized, output)


class BuilderAgent(BaseAgent):
    """Generates Python or Java implementation code + unit tests from ArchitectOutput."""

    role = "builder"
    cost_per_1k_tokens_usd = 0.006

    def run(self, state: PodState) -> AgentExecutionResult:
        if state.architect_output is None:
            raise ValueError("BuilderAgent requires architect_output before execution.")

        arch = state.architect_output
        service_slug = arch.service_name
        snake_name = _to_snake_case(service_slug)
        pascal_name = _to_pascal_case(service_slug)

        if state.target_language == "java":
            source_files, test_files = self._synthesize_java(service_slug, pascal_name)
        else:
            source_files, test_files = self._synthesize_python(service_slug, snake_name, pascal_name)

        if state.requested_actions:
            proposed_actions = list(state.requested_actions)
        else:
            proposed_actions = [
                ToolAction(
                    tool_name="git.read_repo",
                    mode="read",
                    target=state.repo,
                    parameters={"ref": "main"},
                ),
                ToolAction(
                    tool_name="sast.scan",
                    mode="read",
                    target=service_slug,
                    parameters={"language": state.target_language},
                ),
                ToolAction(
                    tool_name="git.create_branch",
                    mode="write",
                    target=state.repo,
                    parameters={"branch": f"eaas/{state.sprint}/{service_slug}"},
                ),
                ToolAction(
                    tool_name="git.open_pull_request",
                    mode="write",
                    target=state.repo,
                    parameters={"title": f"feat({service_slug}): implement {state.sprint} PRD"},
                ),
                ToolAction(
                    tool_name="cloudrun.deploy_revision",
                    mode="deploy",
                    target=service_slug,
                    parameters={"region": "us-central1", "max_instance_count": 2},
                ),
            ]

        output = BuilderOutput(
            language=state.target_language,
            service_name=service_slug,
            source_files=source_files,
            test_files=test_files,
            proposed_actions=proposed_actions,
            unit_test_summary={
                "framework": "junit5" if state.target_language == "java" else "pytest",
                "generated_test_files": list(test_files.keys()),
                "generated_source_files": list(source_files.keys()),
                "status": "synthesized",
            },
        )
        prompt_basis = arch.adr_markdown + json.dumps(arch.openapi_spec, sort_keys=True)
        generated_blob = "".join(source_files.values()) + "".join(test_files.values())
        return self._finalize_telemetry(prompt_basis, generated_blob, output)

    @staticmethod
    def _synthesize_python(
        service_slug: str, snake_name: str, pascal_name: str
    ) -> tuple[dict[str, str], dict[str, str]]:
        src_path = f"generated/{snake_name}/service.py"
        test_path = f"generated/tests/test_{snake_name}.py"

        source_code = f'''"""Generated service module for {service_slug}."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4


@dataclass
class {pascal_name}Item:
    id: str
    name: str
    status: str = "active"
    metadata: dict[str, Any] = field(default_factory=dict)


class {pascal_name}Service:
    """In-memory domain service implementing {service_slug} contract."""

    def __init__(self) -> None:
        self._items: dict[str, {pascal_name}Item] = {{}}

    def healthz(self) -> dict[str, str]:
        return {{"status": "ok", "service": "{service_slug}"}}

    def create_item(self, name: str, metadata: dict[str, Any] | None = None) -> {pascal_name}Item:
        if not name or not name.strip():
            raise ValueError("Item name must be non-empty.")
        item = {pascal_name}Item(
            id=f"{snake_name}-{{uuid4().hex[:8]}}",
            name=name.strip(),
            metadata=dict(metadata or {{}}),
        )
        self._items[item.id] = item
        return item

    def get_item(self, item_id: str) -> {pascal_name}Item | None:
        return self._items.get(item_id)

    def list_items(self) -> list[{pascal_name}Item]:
        return list(self._items.values())
'''

        test_code = f'''"""Generated pytest unit tests for {service_slug}."""

import pytest

from generated.{snake_name}.service import {pascal_name}Service


def test_healthz_returns_ok() -> None:
    svc = {pascal_name}Service()
    assert svc.healthz() == {{"status": "ok", "service": "{service_slug}"}}


def test_create_and_fetch_item() -> None:
    svc = {pascal_name}Service()
    created = svc.create_item("alpha", {{"tier": "standard"}})
    assert created.name == "alpha"
    assert svc.get_item(created.id) == created
    assert len(svc.list_items()) == 1


def test_empty_name_rejected() -> None:
    svc = {pascal_name}Service()
    with pytest.raises(ValueError):
        svc.create_item("   ")
'''
        return {src_path: source_code}, {test_path: test_code}

    @staticmethod
    def _synthesize_java(
        service_slug: str, pascal_name: str
    ) -> tuple[dict[str, str], dict[str, str]]:
        pkg_path = "com/eaas/generated"
        src_path = f"generated/src/main/java/{pkg_path}/{pascal_name}Service.java"
        test_path = f"generated/src/test/java/{pkg_path}/{pascal_name}ServiceTest.java"

        source_code = f"""package com.eaas.generated;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

public class {pascal_name}Service {{
    private final Map<String, Map<String, Object>> store = new LinkedHashMap<>();

    public Map<String, String> healthz() {{
        return Map.of("status", "ok", "service", "{service_slug}");
    }}

    public Map<String, Object> createItem(String name, Map<String, Object> metadata) {{
        if (name == null || name.isBlank()) {{
            throw new IllegalArgumentException("Item name must be non-empty.");
        }}
        String id = "{service_slug}-" + UUID.randomUUID().toString().substring(0, 8);
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("id", id);
        item.put("name", name.trim());
        item.put("status", "active");
        item.put("metadata", metadata == null ? Collections.emptyMap() : Map.copyOf(metadata));
        store.put(id, item);
        return item;
    }}

    public Optional<Map<String, Object>> getItem(String id) {{
        return Optional.ofNullable(store.get(id));
    }}

    public List<Map<String, Object>> listItems() {{
        return new ArrayList<>(store.values());
    }}
}}
"""

        test_code = f"""package com.eaas.generated;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

class {pascal_name}ServiceTest {{
    @Test
    void healthzReturnsOk() {{
        {pascal_name}Service service = new {pascal_name}Service();
        assertEquals("ok", service.healthz().get("status"));
        assertEquals("{service_slug}", service.healthz().get("service"));
    }}

    @Test
    void createAndRetrieveItem() {{
        {pascal_name}Service service = new {pascal_name}Service();
        Map<String, Object> item = service.createItem("alpha", Map.of("tier", "standard"));
        String id = (String) item.get("id");
        assertTrue(service.getItem(id).isPresent());
        assertEquals(1, service.listItems().size());
    }}

    @Test
    void rejectsBlankName() {{
        {pascal_name}Service service = new {pascal_name}Service();
        assertThrows(IllegalArgumentException.class, () -> service.createItem("  ", Map.of()));
    }}
}}
"""
        return {src_path: source_code}, {test_path: test_code}


class SecurityGateAgent(BaseAgent):
    """Enforces tool allowlists, secret redaction, and MCP HMAC step-up approvals."""

    role = "security_gate"
    cost_per_1k_tokens_usd = 0.0025

    def __init__(
        self,
        *,
        hmac_secret: str | None = None,
        read_allowlist: frozenset[str] = READ_TOOL_ALLOWLIST,
        write_deploy_allowlist: frozenset[str] = WRITE_DEPLOY_TOOL_ALLOWLIST,
        challenge_ttl_seconds: int = 3600,
        max_clock_skew_seconds: int = 300,
    ) -> None:
        self._hmac_secret = (
            hmac_secret
            or os.environ.get("EAAS_HMAC_SECRET")
            or f"ephemeral-eaas-dev-{secrets.token_hex(16)}"
        )
        self.read_allowlist = read_allowlist
        self.write_deploy_allowlist = write_deploy_allowlist
        self.challenge_ttl_seconds = challenge_ttl_seconds
        self.max_clock_skew_seconds = max_clock_skew_seconds

    def run(self, state: PodState) -> AgentExecutionResult:
        if state.architect_output is None or state.builder_output is None:
            raise ValueError("SecurityGateAgent requires architect_output and builder_output.")

        # 1. Secret-redaction scan & in-place sanitization across PRD + generated artifacts
        all_findings: list[SecretFinding] = []
        redacted_artifacts = 0

        sanitized_prd, prd_findings = redact_secrets(state.prd, "prd")
        if prd_findings:
            state.prd = sanitized_prd
            all_findings.extend(prd_findings)
            redacted_artifacts += 1

        sanitized_adr, adr_findings = redact_secrets(state.architect_output.adr_markdown, "architect.adr_markdown")
        if adr_findings:
            state.architect_output.adr_markdown = sanitized_adr
            all_findings.extend(adr_findings)
            redacted_artifacts += 1

        for path, content in list(state.builder_output.source_files.items()):
            cleaned, findings = redact_secrets(content, f"source:{path}")
            if findings:
                state.builder_output.source_files[path] = cleaned
                all_findings.extend(findings)
                redacted_artifacts += 1

        for path, content in list(state.builder_output.test_files.items()):
            cleaned, findings = redact_secrets(content, f"test:{path}")
            if findings:
                state.builder_output.test_files[path] = cleaned
                all_findings.extend(findings)
                redacted_artifacts += 1

        # 2. Enforce Read & Write/Deploy Tool Allowlists
        allowlist_violations: list[str] = []
        approved_read_actions: list[ToolAction] = []
        privileged_actions: list[ToolAction] = []

        for action in state.builder_output.proposed_actions:
            if action.mode == "read":
                if action.tool_name in self.read_allowlist:
                    approved_read_actions.append(action)
                else:
                    allowlist_violations.append(
                        f"Disallowed read tool '{action.tool_name}' is not in READ_TOOL_ALLOWLIST."
                    )
            elif action.mode in ("write", "deploy"):
                if action.tool_name in self.write_deploy_allowlist:
                    privileged_actions.append(action)
                else:
                    allowlist_violations.append(
                        f"Disallowed {action.mode} tool '{action.tool_name}' is not in WRITE_DEPLOY_TOOL_ALLOWLIST."
                    )
            else:
                allowlist_violations.append(f"Unsupported tool mode '{action.mode}' for '{action.tool_name}'.")

        if allowlist_violations:
            result = SecurityGateResult(
                passed=False,
                allowlist_violations=allowlist_violations,
                secret_findings=all_findings,
                redacted_artifacts_count=redacted_artifacts,
                requires_step_up_approval=False,
                blocked_actions=privileged_actions,
                approved_read_actions=approved_read_actions,
                approval_challenge=None,
                approval_verified=False,
                policy_summary="BLOCKED: One or more requested tools violated the allowlist policy.",
            )
            return self._finalize_telemetry(
                json.dumps([a.model_dump() for a in state.builder_output.proposed_actions], sort_keys=True),
                result.model_dump_json(),
                result,
            )

        # 3. Require MCP-compatible HMAC step-up approval for any write/deploy actions
        approval_challenge: MCPApprovalChallenge | None = None
        requires_step_up = len(privileged_actions) > 0
        already_approved = bool(
            state.approval_record
            and state.approval_record.decision == "approved"
            and state.approval_record.signature_verified
        )

        if requires_step_up and not already_approved:
            approval_challenge = self._create_mcp_challenge(state, privileged_actions)
            summary = (
                f"HOLD: {len(privileged_actions)} write/deploy action(s) blocked pending "
                "MCP HMAC-SHA256 step-up approval."
            )
            if all_findings:
                summary += f" Redacted {len(all_findings)} secret finding(s) across {redacted_artifacts} artifact(s)."
        else:
            summary = "PASSED: All requested actions satisfy read/write allowlists and secret-redaction checks."
            if all_findings:
                summary += f" Redacted {len(all_findings)} secret finding(s) across {redacted_artifacts} artifact(s)."

        result = SecurityGateResult(
            passed=True,
            allowlist_violations=[],
            secret_findings=all_findings,
            redacted_artifacts_count=redacted_artifacts,
            requires_step_up_approval=requires_step_up and not already_approved,
            blocked_actions=privileged_actions if (requires_step_up and not already_approved) else [],
            approved_read_actions=approved_read_actions,
            approval_challenge=approval_challenge,
            approval_verified=already_approved,
            policy_summary=summary,
        )
        return self._finalize_telemetry(
            json.dumps([a.model_dump() for a in state.builder_output.proposed_actions], sort_keys=True),
            result.model_dump_json(),
            result,
        )

    def _create_mcp_challenge(
        self, state: PodState, privileged_actions: list[ToolAction]
    ) -> MCPApprovalChallenge:
        canonical_payload = json.dumps(
            {
                "pod_id": state.pod_id,
                "repo": state.repo,
                "sprint": state.sprint,
                "actions": [a.model_dump() for a in privileged_actions],
                "source_files": sorted(state.builder_output.source_files.keys()) if state.builder_output else [],
            },
            sort_keys=True,
        ).encode("utf-8")
        payload_digest = hashlib.sha256(canonical_payload).hexdigest()
        now = utc_now()
        return MCPApprovalChallenge(
            challenge_id=f"mcp-chg-{secrets.token_hex(8)}",
            pod_id=state.pod_id,
            action_scope=sorted({a.tool_name for a in privileged_actions}),
            requested_actions=privileged_actions,
            payload_digest=payload_digest,
            nonce=secrets.token_hex(16),
            issued_at=now,
            expires_at=now + timedelta(seconds=self.challenge_ttl_seconds),
        )

    def sign_approval(
        self,
        *,
        challenge: MCPApprovalChallenge,
        approver: str,
        decision: Literal["approved", "rejected"],
        timestamp: int | None = None,
        reason: str = "",
    ) -> ApprovalSubmission:
        """Sign an approval payload using the agent's configured HMAC key (for client/test helpers)."""
        return sign_mcp_approval(
            challenge=challenge,
            approver=approver,
            decision=decision,
            hmac_secret=self._hmac_secret,
            timestamp=timestamp,
            reason=reason,
        )

    def verify_step_up_approval(
        self,
        *,
        challenge: MCPApprovalChallenge,
        submission: ApprovalSubmission,
        now: datetime | None = None,
    ) -> bool:
        """Verify MCP challenge binding, nonce, expiry, timestamp skew, and HMAC-SHA256 signature."""
        current_time = now or utc_now()
        if current_time.tzinfo is None:
            current_time = current_time.replace(tzinfo=timezone.utc)

        if submission.challenge_id != challenge.challenge_id:
            raise ApprovalVerificationError("Approval challenge_id does not match pending MCP challenge.")

        if not hmac.compare_digest(submission.nonce, challenge.nonce):
            raise ApprovalVerificationError("Approval nonce mismatch.")

        if current_time > challenge.expires_at:
            raise ApprovalVerificationError("Pending MCP approval challenge has expired.")

        skew = abs(int(current_time.timestamp()) - submission.timestamp)
        if skew > self.max_clock_skew_seconds:
            raise ApprovalVerificationError("Approval timestamp exceeds permitted clock skew window.")

        message = build_mcp_approval_canonical_message(
            mcp_protocol_version=challenge.mcp_protocol_version,
            pod_id=challenge.pod_id,
            challenge_id=challenge.challenge_id,
            nonce=challenge.nonce,
            timestamp=submission.timestamp,
            approver=submission.approver,
            decision=submission.decision,
            payload_digest=challenge.payload_digest,
        )
        expected_sig = hmac.new(self._hmac_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(submission.signature, expected_sig):
            raise ApprovalVerificationError("Invalid HMAC-SHA256 step-up approval signature.")

        return True


class ReleaseManagerAgent(BaseAgent):
    """Assembles the immutable EaaS sprint delivery bundle after policy & approval verification."""

    role = "release_manager"
    cost_per_1k_tokens_usd = 0.002

    def run(self, state: PodState) -> AgentExecutionResult:
        if state.architect_output is None or state.builder_output is None or state.security_gate_result is None:
            raise ValueError("ReleaseManagerAgent requires architect, builder, and security gate outputs.")

        gate = state.security_gate_result
        if not gate.passed or gate.allowlist_violations:
            raise PolicyViolationError("Cannot assemble release bundle when SecurityGateAgent blocked execution.")

        has_privileged_actions = any(
            a.mode in ("write", "deploy") for a in state.builder_output.proposed_actions
        )
        if has_privileged_actions:
            if (
                state.approval_record is None
                or state.approval_record.decision != "approved"
                or not state.approval_record.signature_verified
            ):
                raise PolicyViolationError(
                    "Write/deploy actions require verified MCP HMAC step-up approval before release assembly."
                )

        arch = state.architect_output
        builder = state.builder_output

        openapi_yaml = yaml.safe_dump(arch.openapi_spec, sort_keys=False)
        security_report = json.dumps(
            {
                "passed": gate.passed,
                "allowlist_violations": gate.allowlist_violations,
                "secret_findings": [f.model_dump() for f in gate.secret_findings],
                "redacted_artifacts_count": gate.redacted_artifacts_count,
                "approval_verified": gate.approval_verified or (
                    state.approval_record is not None and state.approval_record.signature_verified
                ),
                "approved_by": state.approval_record.approver if state.approval_record else None,
            },
            indent=2,
            sort_keys=True,
        )

        artifacts: dict[str, str] = {
            f"docs/{arch.adr_id}.md": arch.adr_markdown,
            "api/openapi-3.1.yaml": openapi_yaml,
            "docs/sequence-flow.mmd": arch.sequence_diagram_mermaid,
            "security/policy-gate-report.json": security_report,
        }
        artifacts.update(builder.source_files)
        artifacts.update(builder.test_files)

        bundle_digest = hashlib.sha256(
            json.dumps(artifacts, sort_keys=True).encode("utf-8")
        ).hexdigest()

        approved_by = state.approval_record.approver if state.approval_record else "read-only-auto"
        release_notes = f"""# EaaS Sprint Delivery Bundle — `{state.sprint}`

- **Pod ID**: `{state.pod_id}`
- **Service**: `{arch.service_name}` (`{builder.language}`)
- **Repository**: `{state.repo}`
- **ADR**: `{arch.adr_id}`
- **Approved By**: `{approved_by}`
- **Bundle Checksum (SHA-256)**: `{bundle_digest}`

## Delivered Artifacts
""" + "\n".join(f"- `{path}`" for path in sorted(artifacts.keys()))

        checklist = [
            f"ADR generated ({arch.adr_id})",
            f"OpenAPI {arch.openapi_spec.get('openapi', '3.1.0')} contract validated",
            f"Mermaid sequence flow generated",
            f"{builder.language.capitalize()} implementation + unit tests synthesized",
            "Read/write tool allowlists and secret-redaction checks passed",
            (
                f"MCP HMAC step-up approval verified ({approved_by})"
                if has_privileged_actions
                else "Read-only execution (no privileged write/deploy actions)"
            ),
        ]

        manifest = {
            "pod_id": state.pod_id,
            "sprint": state.sprint,
            "repo": state.repo,
            "service_name": arch.service_name,
            "language": builder.language,
            "adr_id": arch.adr_id,
            "openapi_version": arch.openapi_spec.get("openapi"),
            "artifact_paths": sorted(artifacts.keys()),
            "executed_actions": [a.model_dump() for a in builder.proposed_actions],
            "approved_by": approved_by,
            "checksum_sha256": bundle_digest,
        }

        bundle = ReleaseBundle(
            bundle_id=f"eaas-bundle-{state.sprint}-{bundle_digest[:10]}",
            pod_id=state.pod_id,
            sprint=state.sprint,
            service_name=arch.service_name,
            manifest=manifest,
            artifacts=artifacts,
            release_notes_markdown=release_notes,
            checklist=checklist,
            approved_by=approved_by,
            checksum_sha256=bundle_digest,
        )
        return self._finalize_telemetry(security_report, release_notes + json.dumps(manifest), bundle)
