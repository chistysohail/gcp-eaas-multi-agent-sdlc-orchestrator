"""End-to-end and unit tests for the EaaS Multi-Agent SDLC Orchestrator."""

from __future__ import annotations

import time
from typing import Any

import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from eaas_orchestrator import (
    ArchitectAgent,
    BuilderAgent,
    MCPApprovalChallenge,
    PodRunRequest,
    PodStatus,
    PolicyViolationError,
    ReleaseManagerAgent,
    RetryPolicy,
    SDLCWorkflowEngine,
    SecurityGateAgent,
    ToolAction,
    TransientStageError,
    create_app,
    sign_mcp_approval,
)

TEST_HMAC_KEY = "unit-test-hmac-signing-key-not-a-prod-secret"

SAMPLE_PRD = """# PRD: Invoice Reconciliation Service
- Expose REST endpoints to create, list, and fetch invoice reconciliation records.
- Enforce Bearer JWT authentication and structured audit logging.
- Deploy to Cloud Run with scale-to-zero and max_instance_count=2.
"""


def _build_test_harness(
    *,
    hmac_secret: str = TEST_HMAC_KEY,
    builder_agent: BuilderAgent | None = None,
    retry_policy: RetryPolicy | None = None,
    sleep_fn: Any = None,
) -> tuple[TestClient, SDLCWorkflowEngine, InMemorySpanExporter, InMemoryMetricReader]:
    span_exporter = InMemorySpanExporter()
    tracer_provider = TracerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(span_exporter))

    metric_reader = InMemoryMetricReader()
    meter_provider = MeterProvider(metric_readers=[metric_reader])

    sec_agent = SecurityGateAgent(hmac_secret=hmac_secret)
    engine = SDLCWorkflowEngine(
        architect_agent=ArchitectAgent(),
        builder_agent=builder_agent or BuilderAgent(),
        security_gate_agent=sec_agent,
        release_manager_agent=ReleaseManagerAgent(),
        retry_policy=retry_policy or RetryPolicy(max_attempts=3, initial_backoff_seconds=0.01),
        tracer_provider=tracer_provider,
        meter_provider=meter_provider,
        sleep_fn=sleep_fn or (lambda _secs: None),
    )
    client = TestClient(create_app(engine))
    return client, engine, span_exporter, metric_reader


def test_healthz_endpoint() -> None:
    client, _, _, _ = _build_test_harness()
    response = client.get("/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "eaas-agent-pod-service"


def test_end_to_end_pod_execution_and_hmac_step_up_gate() -> None:
    """Verify PRD -> ADR + OpenAPI 3.1 + code + tests, auto-block on write/deploy, and HMAC approval resume."""
    client, _, _, _ = _build_test_harness()

    run_resp = client.post(
        "/v1/pods/run",
        json={
            "prd": SAMPLE_PRD,
            "repo": "chistysohail/invoice-reconciler",
            "sprint": "sprint-14",
            "target_language": "python",
        },
    )
    assert run_resp.status_code == 200
    pod = run_resp.json()
    pod_id = pod["pod_id"]

    # 1. Verify ArchitectAgent generated ADR, OpenAPI 3.1.0 spec, and Mermaid sequence flow
    arch = pod["architect_output"]
    assert arch is not None
    assert arch["adr_id"] == "ADR-SPRINT-14-001"
    assert "Architecture Decision" in arch["adr_markdown"]
    assert arch["openapi_spec"]["openapi"] == "3.1.0"
    assert "/healthz" in arch["openapi_spec"]["paths"]
    assert "sequenceDiagram" in arch["sequence_diagram_mermaid"]

    # 2. Verify BuilderAgent generated Python implementation + pytest unit tests
    builder = pod["builder_output"]
    assert builder is not None
    assert builder["language"] == "python"
    assert len(builder["source_files"]) == 1
    assert len(builder["test_files"]) == 1
    src_content = next(iter(builder["source_files"].values()))
    test_content = next(iter(builder["test_files"].values()))
    assert "class InvoiceReconciliationServiceService" in src_content or "def create_item" in src_content
    assert "import pytest" in test_content

    # 3. Verify SecurityGateAgent automatically paused unapproved write/deploy actions
    assert pod["status"] == PodStatus.WAITING_APPROVAL.value
    assert pod["release_bundle"] is None
    gate = pod["security_gate_result"]
    assert gate["passed"] is True
    assert gate["requires_step_up_approval"] is True
    assert len(gate["blocked_actions"]) >= 2
    assert pod["pending_challenge"] is not None
    assert pod["pending_challenge"]["signature_algorithm"] == "HMAC-SHA256"

    # 4. Submitting an invalid/forged HMAC signature MUST be blocked (HTTP 403) and keep WAITING_APPROVAL
    challenge = MCPApprovalChallenge.model_validate(pod["pending_challenge"])
    bad_submission = sign_mcp_approval(
        challenge=challenge,
        approver="principal.engineer@example.com",
        decision="approved",
        hmac_secret="wrong-signing-key",
    )
    forged_resp = client.post(
        f"/v1/pods/{pod_id}/approve",
        json=bad_submission.model_dump(),
    )
    assert forged_resp.status_code == 403

    still_waiting = client.get(f"/v1/pods/{pod_id}").json()
    assert still_waiting["status"] == PodStatus.WAITING_APPROVAL.value
    assert still_waiting["release_bundle"] is None

    # 5. Submit valid MCP HMAC-SHA256 step-up approval -> WAITING_APPROVAL -> APPROVED -> COMPLETED
    valid_submission = sign_mcp_approval(
        challenge=challenge,
        approver="principal.engineer@example.com",
        decision="approved",
        hmac_secret=TEST_HMAC_KEY,
        reason="Reviewed ADR, OpenAPI 3.1 contract, tests, and Cloud Run guardrails.",
    )
    approve_resp = client.post(
        f"/v1/pods/{pod_id}/approve",
        json=valid_submission.model_dump(),
    )
    assert approve_resp.status_code == 200
    completed = approve_resp.json()

    assert completed["status"] == PodStatus.COMPLETED.value
    assert completed["pending_challenge"] is None
    assert completed["approval_record"]["signature_verified"] is True
    assert completed["approval_record"]["approver"] == "principal.engineer@example.com"

    # Verify explicit WAITING_APPROVAL -> APPROVED transition is recorded in history
    transitions = [(t["from_status"], t["to_status"]) for t in completed["history"]]
    assert (PodStatus.WAITING_APPROVAL.value, PodStatus.APPROVED.value) in transitions
    assert (PodStatus.APPROVED.value, PodStatus.COMPLETED.value) in transitions

    # 6. Verify ReleaseManagerAgent assembled sprint delivery bundle
    bundle = completed["release_bundle"]
    assert bundle is not None
    assert bundle["sprint"] == "sprint-14"
    assert bundle["approved_by"] == "principal.engineer@example.com"
    assert len(bundle["checksum_sha256"]) == 64
    assert "api/openapi-3.1.yaml" in bundle["artifacts"]
    assert "docs/sequence-flow.mmd" in bundle["artifacts"]
    assert "security/policy-gate-report.json" in bundle["artifacts"]

    # 7. Verify GET /v1/pods/{pod_id} returns persisted COMPLETED state
    fetched = client.get(f"/v1/pods/{pod_id}")
    assert fetched.status_code == 200
    assert fetched.json()["status"] == PodStatus.COMPLETED.value
    assert fetched.json()["release_bundle"]["bundle_id"] == bundle["bundle_id"]


def test_java_code_and_junit_generation() -> None:
    """Verify BuilderAgent generates Java implementation + JUnit 5 tests."""
    client, _, _, _ = _build_test_harness()

    run_resp = client.post(
        "/v1/pods/run",
        json={
            "prd": "PRD: Ledger Settlement API\n- Record double-entry settlement postings.",
            "repo": "chistysohail/ledger-settlement",
            "sprint": "sprint-15",
            "target_language": "java",
            "requested_actions": [
                {"tool_name": "git.read_repo", "mode": "read", "target": "chistysohail/ledger-settlement"}
            ],
        },
    )
    assert run_resp.status_code == 200
    pod = run_resp.json()

    # Read-only actions complete without pausing for step-up approval
    assert pod["status"] == PodStatus.COMPLETED.value
    builder = pod["builder_output"]
    assert builder["language"] == "java"
    assert any(path.endswith(".java") for path in builder["source_files"])
    assert any(path.endswith("Test.java") for path in builder["test_files"])
    test_source = next(iter(builder["test_files"].values()))
    assert "org.junit.jupiter.api.Test" in test_source


def test_security_gate_blocks_disallowed_tools_and_redacts_secrets() -> None:
    """Verify tool allowlist enforcement and in-place secret redaction without leaking raw values."""
    client, _, _, _ = _build_test_harness()

    # Construct synthetic test token dynamically so static scanners recognize it as synthetic test data
    synthetic_token = "ghp_" + ("9" * 24)
    prd_with_secret = f"PRD: Telemetry Collector\n- Connect using token {synthetic_token} for staging."

    resp = client.post(
        "/v1/pods/run",
        json={
            "prd": prd_with_secret,
            "repo": "chistysohail/telemetry-collector",
            "sprint": "sprint-16",
            "requested_actions": [
                {"tool_name": "git.read_repo", "mode": "read", "target": "repo"},
                {"tool_name": "shell.exec", "mode": "write", "target": "prod-cluster"},
            ],
        },
    )
    assert resp.status_code == 200
    pod = resp.json()

    assert pod["status"] == PodStatus.BLOCKED.value
    assert pod["release_bundle"] is None
    gate = pod["security_gate_result"]
    assert gate["passed"] is False
    assert any("shell.exec" in msg for msg in gate["allowlist_violations"])
    assert len(gate["secret_findings"]) >= 1
    assert gate["redacted_artifacts_count"] >= 1

    # Ensure raw synthetic token does NOT appear anywhere in persisted state or ADR
    assert synthetic_token not in pod["prd"]
    assert synthetic_token not in pod["architect_output"]["adr_markdown"]
    assert "[REDACTED:GITHUB_TOKEN]" in pod["prd"]


def test_release_manager_refuses_bypass_without_approval() -> None:
    """Verify ReleaseManagerAgent defensively refuses unapproved write/deploy execution."""
    _, engine, _, _ = _build_test_harness()
    state = engine.run_pod(
        PodRunRequest(
            prd=SAMPLE_PRD,
            repo="chistysohail/invoice-reconciler",
            sprint="sprint-17",
        )
    )
    assert state.status == PodStatus.WAITING_APPROVAL

    with pytest.raises(PolicyViolationError, match="step-up approval"):
        engine.release_manager_agent.run(state)


def test_human_rejection_transitions_to_rejected() -> None:
    """Verify signed rejection transitions pod to REJECTED without assembling a release bundle."""
    client, _, _, _ = _build_test_harness()

    pod = client.post("/v1/pods/run", json={"prd": SAMPLE_PRD}).json()
    challenge = MCPApprovalChallenge.model_validate(pod["pending_challenge"])

    rejection = sign_mcp_approval(
        challenge=challenge,
        approver="security.lead@example.com",
        decision="rejected",
        hmac_secret=TEST_HMAC_KEY,
        reason="Requires additional threat modeling.",
    )
    resp = client.post(f"/v1/pods/{pod['pod_id']}/approve", json=rejection.model_dump())
    assert resp.status_code == 200
    rejected = resp.json()
    assert rejected["status"] == PodStatus.REJECTED.value
    assert rejected["release_bundle"] is None
    assert rejected["approval_record"]["decision"] == "rejected"


def test_expired_or_skewed_timestamp_rejected() -> None:
    """Verify stale timestamps outside allowed clock skew fail HMAC step-up verification."""
    client, _, _, _ = _build_test_harness()
    pod = client.post("/v1/pods/run", json={"prd": SAMPLE_PRD}).json()
    challenge = MCPApprovalChallenge.model_validate(pod["pending_challenge"])

    stale_submission = sign_mcp_approval(
        challenge=challenge,
        approver="ops.lead@example.com",
        decision="approved",
        hmac_secret=TEST_HMAC_KEY,
        timestamp=int(time.time()) - 3600,
    )
    resp = client.post(f"/v1/pods/{pod['pod_id']}/approve", json=stale_submission.model_dump())
    assert resp.status_code == 403


def test_workflow_retry_and_exponential_backoff() -> None:
    """Verify deterministic retry/backoff recovers from transient stage errors."""

    class FlakyBuilderAgent(BuilderAgent):
        def __init__(self) -> None:
            self.calls = 0

        def run(self, state: Any) -> Any:
            self.calls += 1
            if self.calls < 3:
                raise TransientStageError(f"Simulated transient timeout on attempt {self.calls}")
            return super().run(state)

    recorded_delays: list[float] = []
    flaky_builder = FlakyBuilderAgent()
    _, engine, _, metric_reader = _build_test_harness(
        builder_agent=flaky_builder,
        retry_policy=RetryPolicy(
            max_attempts=3,
            initial_backoff_seconds=0.05,
            backoff_multiplier=2.0,
            max_backoff_seconds=0.5,
        ),
        sleep_fn=recorded_delays.append,
    )

    state = engine.run_pod(
        PodRunRequest(
            prd=SAMPLE_PRD,
            requested_actions=[ToolAction(tool_name="git.read_repo", mode="read", target="repo")],
        )
    )
    assert state.status == PodStatus.COMPLETED
    assert flaky_builder.calls == 3
    assert recorded_delays == [0.05, 0.1]

    # Confirm retry telemetry was recorded
    builder_telemetry = [t for t in state.telemetry if t.agent_role == "builder"]
    assert len(builder_telemetry) == 1
    assert builder_telemetry[0].attempt == 3

    metrics_data = metric_reader.get_metrics_data()
    retry_points = []
    for rm in metrics_data.resource_metrics:
        for sm in rm.scope_metrics:
            for metric in sm.metrics:
                if metric.name == "eaas.stage.retries":
                    retry_points.extend(metric.data.data_points)
    assert sum(dp.value for dp in retry_points) == 2


def test_opentelemetry_spans_and_metrics_capture() -> None:
    """Verify OTel spans and metrics capture pod_id, agent_role, stage_latency_ms, tokens_used, cost_usd."""
    client, _, span_exporter, metric_reader = _build_test_harness()

    run_pod = client.post(
        "/v1/pods/run",
        json={
            "prd": SAMPLE_PRD,
            "repo": "chistysohail/otel-verified-service",
            "sprint": "sprint-18",
        },
    ).json()
    pod_id = run_pod["pod_id"]
    challenge = MCPApprovalChallenge.model_validate(run_pod["pending_challenge"])

    approval = sign_mcp_approval(
        challenge=challenge,
        approver="sre.approver@example.com",
        decision="approved",
        hmac_secret=TEST_HMAC_KEY,
    )
    done_pod = client.post(f"/v1/pods/{pod_id}/approve", json=approval.model_dump()).json()
    assert done_pod["status"] == PodStatus.COMPLETED.value

    spans = span_exporter.get_finished_spans()
    stage_spans = [s for s in spans if s.name.startswith("eaas.stage.")]
    span_names = {s.name for s in stage_spans}
    assert {
        "eaas.stage.architect",
        "eaas.stage.builder",
        "eaas.stage.security_gate",
        "eaas.stage.release_manager",
    }.issubset(span_names)

    expected_roles = {"architect", "builder", "security_gate", "release_manager"}
    seen_roles: set[str] = set()
    for span in stage_spans:
        attrs = dict(span.attributes or {})
        assert attrs["pod_id"] == pod_id
        assert attrs["agent_role"] in expected_roles
        assert isinstance(attrs["stage_latency_ms"], (int, float))
        assert attrs["stage_latency_ms"] >= 0.0
        assert isinstance(attrs["tokens_used"], int)
        assert attrs["tokens_used"] > 0
        assert isinstance(attrs["cost_usd"], float)
        assert attrs["cost_usd"] > 0.0
        seen_roles.add(str(attrs["agent_role"]))

    assert seen_roles == expected_roles

    # Verify OTel metrics exported for latency, tokens, and cost
    metrics_data = metric_reader.get_metrics_data()
    metric_names: set[str] = set()
    for rm in metrics_data.resource_metrics:
        for sm in rm.scope_metrics:
            for metric in sm.metrics:
                metric_names.add(metric.name)
                if metric.name in ("eaas.stage.latency_ms", "eaas.agent.tokens_used", "eaas.agent.cost_usd"):
                    assert len(metric.data.data_points) >= 4
                    for dp in metric.data.data_points:
                        assert dp.attributes["pod_id"] == pod_id
                        assert dp.attributes["agent_role"] in expected_roles

    assert {"eaas.stage.latency_ms", "eaas.agent.tokens_used", "eaas.agent.cost_usd"}.issubset(
        metric_names
    )
