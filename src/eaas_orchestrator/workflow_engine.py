"""Deterministic multi-agent SDLC workflow state machine with HITL & OpenTelemetry.

Features:
- Explicit deterministic stage graph:
  ARCHITECT -> BUILDER -> SECURITY_GATE -> (WAITING_APPROVAL -> APPROVED) -> RELEASE_MANAGER -> COMPLETED
- Exponential retry/backoff on transient stage errors
- Human-in-the-loop pause/resume guarded by SecurityGateAgent MCP HMAC verification
- OpenTelemetry spans and metrics capturing:
  pod_id, agent_role, stage_latency_ms, tokens_used, cost_usd
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Protocol

from opentelemetry import metrics, trace
from opentelemetry.metrics import MeterProvider
from opentelemetry.sdk.metrics import MeterProvider as SDKMeterProvider
from opentelemetry.sdk.trace import TracerProvider as SDKTracerProvider
from opentelemetry.trace import Status, StatusCode, TracerProvider

from eaas_orchestrator.agents import (
    AgentExecutionResult,
    ApprovalVerificationError,
    ArchitectAgent,
    BuilderAgent,
    PolicyViolationError,
    ReleaseManagerAgent,
    SecurityGateAgent,
)
from eaas_orchestrator.models import (
    AgentTelemetry,
    ApprovalRecord,
    ApprovalSubmission,
    PodRunRequest,
    PodState,
    PodStatus,
    StageTransition,
    WorkflowStage,
    utc_now,
)


class TransientStageError(RuntimeError):
    """Retryable failure raised by a stage (e.g. transient API timeout or rate limit)."""


class PodNotFoundError(KeyError):
    """Raised when a requested pod_id does not exist in state store."""


class InvalidPodStateError(RuntimeError):
    """Raised when an operation is invalid for the pod's current lifecycle status."""


@dataclass(frozen=True)
class RetryPolicy:
    """Exponential backoff retry configuration for transient stage failures."""

    max_attempts: int = 3
    initial_backoff_seconds: float = 0.05
    backoff_multiplier: float = 2.0
    max_backoff_seconds: float = 1.0

    def delay_for_attempt(self, attempt: int) -> float:
        """Compute delay before retry following 1-indexed failed attempt."""
        delay = self.initial_backoff_seconds * (self.backoff_multiplier ** max(0, attempt - 1))
        return min(delay, self.max_backoff_seconds)


class PodStateStore(Protocol):
    """State persistence contract (in-memory locally, Firestore in GCP)."""

    def save(self, state: PodState) -> None: ...

    def get(self, pod_id: str) -> PodState | None: ...

    def list_ids(self) -> list[str]: ...


class InMemoryPodStateStore:
    """Thread-safe in-memory PodState persistence for local runs and unit tests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._records: dict[str, PodState] = {}

    def save(self, state: PodState) -> None:
        with self._lock:
            self._records[state.pod_id] = state.model_copy(deep=True)

    def get(self, pod_id: str) -> PodState | None:
        with self._lock:
            found = self._records.get(pod_id)
            return found.model_copy(deep=True) if found is not None else None

    def list_ids(self) -> list[str]:
        with self._lock:
            return list(self._records.keys())


# Explicit deterministic stage graph
STAGE_TRANSITIONS: dict[WorkflowStage, WorkflowStage] = {
    WorkflowStage.ARCHITECT: WorkflowStage.BUILDER,
    WorkflowStage.BUILDER: WorkflowStage.SECURITY_GATE,
    WorkflowStage.SECURITY_GATE: WorkflowStage.RELEASE_MANAGER,
    WorkflowStage.HUMAN_APPROVAL: WorkflowStage.RELEASE_MANAGER,
    WorkflowStage.RELEASE_MANAGER: WorkflowStage.COMPLETED,
}


class SDLCWorkflowEngine:
    """Deterministic multi-agent SDLC pod state machine with OTel telemetry."""

    def __init__(
        self,
        *,
        architect_agent: ArchitectAgent | None = None,
        builder_agent: BuilderAgent | None = None,
        security_gate_agent: SecurityGateAgent | None = None,
        release_manager_agent: ReleaseManagerAgent | None = None,
        state_store: PodStateStore | None = None,
        retry_policy: RetryPolicy | None = None,
        tracer_provider: TracerProvider | None = None,
        meter_provider: MeterProvider | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.architect_agent = architect_agent or ArchitectAgent()
        self.builder_agent = builder_agent or BuilderAgent()
        self.security_gate_agent = security_gate_agent or SecurityGateAgent()
        self.release_manager_agent = release_manager_agent or ReleaseManagerAgent()
        self.state_store = state_store or InMemoryPodStateStore()
        self.retry_policy = retry_policy or RetryPolicy()
        self._sleep = sleep_fn

        self._tracer_provider = tracer_provider or self._default_tracer_provider()
        self._meter_provider = meter_provider or self._default_meter_provider()
        self._tracer = self._tracer_provider.get_tracer("eaas_orchestrator.workflow_engine", "0.1.0")
        self._meter = self._meter_provider.get_meter("eaas_orchestrator.workflow_engine", "0.1.0")

        self._stage_latency_hist = self._meter.create_histogram(
            name="eaas.stage.latency_ms",
            unit="ms",
            description="Latency of each multi-agent SDLC workflow stage in milliseconds.",
        )
        self._tokens_counter = self._meter.create_counter(
            name="eaas.agent.tokens_used",
            unit="tokens",
            description="Tokens consumed by each specialized SDLC agent.",
        )
        self._cost_counter = self._meter.create_counter(
            name="eaas.agent.cost_usd",
            unit="USD",
            description="Estimated USD cost incurred by each specialized SDLC agent.",
        )
        self._retry_counter = self._meter.create_counter(
            name="eaas.stage.retries",
            unit="1",
            description="Number of transient retries executed per SDLC stage.",
        )

    @staticmethod
    def _default_tracer_provider() -> TracerProvider:
        provider = trace.get_tracer_provider()
        if isinstance(provider, SDKTracerProvider):
            return provider
        return SDKTracerProvider()

    @staticmethod
    def _default_meter_provider() -> MeterProvider:
        provider = metrics.get_meter_provider()
        if isinstance(provider, SDKMeterProvider):
            return provider
        return SDKMeterProvider()

    def get_pod(self, pod_id: str) -> PodState:
        """Fetch persisted PodState or raise PodNotFoundError."""
        state = self.state_store.get(pod_id)
        if state is None:
            raise PodNotFoundError(f"Pod '{pod_id}' not found.")
        return state

    def run_pod(self, request: PodRunRequest) -> PodState:
        """Execute a pod from PRD through Architect -> Builder -> SecurityGate (-> Release)."""
        pod_id = request.pod_id or f"pod-{uuid.uuid4().hex[:12]}"
        state = PodState(
            pod_id=pod_id,
            repo=request.repo,
            sprint=request.sprint,
            prd=request.prd,
            target_language=request.target_language,
            requested_actions=list(request.requested_actions or []),
            status=PodStatus.PENDING,
            current_stage=WorkflowStage.ARCHITECT,
        )
        self._transition(state, PodStatus.RUNNING, WorkflowStage.ARCHITECT, "Pod execution started.")

        with self._tracer.start_as_current_span("eaas.pod.run") as root_span:
            root_span.set_attribute("pod_id", state.pod_id)
            root_span.set_attribute("eaas.repo", state.repo)
            root_span.set_attribute("eaas.sprint", state.sprint)
            root_span.set_attribute("eaas.target_language", state.target_language)

            try:
                self._drive_state_machine(state)
            except Exception as exc:
                state.error = str(exc)
                self._transition(state, PodStatus.FAILED, state.current_stage, f"Stage failed: {exc}")
                root_span.record_exception(exc)
                root_span.set_status(Status(StatusCode.ERROR, str(exc)))
                raise
            finally:
                root_span.set_attribute("eaas.final_status", state.status.value)
                root_span.set_attribute("tokens_used", state.total_tokens_used)
                root_span.set_attribute("cost_usd", round(state.total_cost_usd, 6))
                self.state_store.save(state)

        return self.get_pod(state.pod_id)

    def approve_pod(self, pod_id: str, submission: ApprovalSubmission) -> PodState:
        """Resume a paused pod in WAITING_APPROVAL after verifying MCP HMAC step-up approval."""
        state = self.get_pod(pod_id)
        if state.status != PodStatus.WAITING_APPROVAL or state.pending_challenge is None:
            raise InvalidPodStateError(
                f"Pod '{pod_id}' is in status '{state.status.value}' and is not awaiting approval."
            )

        with self._tracer.start_as_current_span("eaas.pod.approve") as span:
            span.set_attribute("pod_id", state.pod_id)
            span.set_attribute("agent_role", "human_approver")
            span.set_attribute("eaas.approver", submission.approver)
            span.set_attribute("eaas.decision", submission.decision)

            start_ns = time.perf_counter_ns()
            try:
                self.security_gate_agent.verify_step_up_approval(
                    challenge=state.pending_challenge,
                    submission=submission,
                )
            except ApprovalVerificationError as exc:
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, str(exc)))
                raise

            latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            span.set_attribute("stage_latency_ms", latency_ms)
            span.set_attribute("tokens_used", 0)
            span.set_attribute("cost_usd", 0.0)

            state.approval_record = ApprovalRecord(
                approver=submission.approver,
                decision=submission.decision,
                challenge_id=submission.challenge_id,
                reason=submission.reason,
                signature_verified=True,
            )

            if submission.decision == "rejected":
                state.pending_challenge = None
                self._transition(
                    state,
                    PodStatus.REJECTED,
                    WorkflowStage.HUMAN_APPROVAL,
                    f"Rejected by {submission.approver}: {submission.reason or 'no reason provided'}",
                )
                self.state_store.save(state)
                return self.get_pod(state.pod_id)

            # Transition WAITING_APPROVAL -> APPROVED, clear pending challenge, then resume graph
            state.pending_challenge = None
            if state.security_gate_result is not None:
                state.security_gate_result.approval_verified = True
                state.security_gate_result.requires_step_up_approval = False
                state.security_gate_result.blocked_actions = []

            self._transition(
                state,
                PodStatus.APPROVED,
                WorkflowStage.HUMAN_APPROVAL,
                f"MCP HMAC step-up approval verified for {submission.approver}.",
            )
            state.current_stage = STAGE_TRANSITIONS[WorkflowStage.HUMAN_APPROVAL]
            self.state_store.save(state)

            try:
                self._drive_state_machine(state)
            except Exception as exc:
                state.error = str(exc)
                self._transition(state, PodStatus.FAILED, state.current_stage, f"Resume failed: {exc}")
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, str(exc)))
                raise
            finally:
                span.set_attribute("eaas.final_status", state.status.value)
                self.state_store.save(state)

        return self.get_pod(state.pod_id)

    def _drive_state_machine(self, state: PodState) -> None:
        """Deterministically execute workflow stages until pause, block, or completion."""
        while state.current_stage != WorkflowStage.COMPLETED:
            stage = state.current_stage

            if stage == WorkflowStage.ARCHITECT:
                result = self._execute_stage_with_retry(
                    state=state,
                    stage=stage,
                    agent_role=self.architect_agent.role,
                    fn=lambda: self.architect_agent.run(state),
                )
                state.architect_output = result.payload
                state.current_stage = STAGE_TRANSITIONS[WorkflowStage.ARCHITECT]
                self.state_store.save(state)

            elif stage == WorkflowStage.BUILDER:
                result = self._execute_stage_with_retry(
                    state=state,
                    stage=stage,
                    agent_role=self.builder_agent.role,
                    fn=lambda: self.builder_agent.run(state),
                )
                state.builder_output = result.payload
                state.current_stage = STAGE_TRANSITIONS[WorkflowStage.BUILDER]
                self.state_store.save(state)

            elif stage == WorkflowStage.SECURITY_GATE:
                result = self._execute_stage_with_retry(
                    state=state,
                    stage=stage,
                    agent_role=self.security_gate_agent.role,
                    fn=lambda: self.security_gate_agent.run(state),
                )
                gate_result = result.payload
                state.security_gate_result = gate_result

                if not gate_result.passed:
                    self._transition(
                        state,
                        PodStatus.BLOCKED,
                        WorkflowStage.SECURITY_GATE,
                        gate_result.policy_summary,
                    )
                    self.state_store.save(state)
                    return

                if gate_result.requires_step_up_approval:
                    state.pending_challenge = gate_result.approval_challenge
                    self._transition(
                        state,
                        PodStatus.WAITING_APPROVAL,
                        WorkflowStage.HUMAN_APPROVAL,
                        gate_result.policy_summary,
                    )
                    self.state_store.save(state)
                    return

                state.current_stage = STAGE_TRANSITIONS[WorkflowStage.SECURITY_GATE]
                self.state_store.save(state)

            elif stage == WorkflowStage.RELEASE_MANAGER:
                result = self._execute_stage_with_retry(
                    state=state,
                    stage=stage,
                    agent_role=self.release_manager_agent.role,
                    fn=lambda: self.release_manager_agent.run(state),
                )
                state.release_bundle = result.payload
                self._transition(
                    state,
                    PodStatus.COMPLETED,
                    WorkflowStage.COMPLETED,
                    f"EaaS sprint delivery bundle '{state.release_bundle.bundle_id}' assembled.",
                )
                self.state_store.save(state)
                return

            else:
                raise InvalidPodStateError(f"Unsupported workflow stage: {stage}")

    def _execute_stage_with_retry(
        self,
        *,
        state: PodState,
        stage: WorkflowStage,
        agent_role: str,
        fn: Callable[[], AgentExecutionResult],
    ) -> AgentExecutionResult:
        """Execute a stage with exponential retry/backoff and OpenTelemetry instrumentation."""
        last_error: Exception | None = None

        for attempt in range(1, self.retry_policy.max_attempts + 1):
            with self._tracer.start_as_current_span(f"eaas.stage.{stage.value}") as span:
                start_ns = time.perf_counter_ns()
                span.set_attribute("pod_id", state.pod_id)
                span.set_attribute("agent_role", agent_role)
                span.set_attribute("eaas.stage", stage.value)
                span.set_attribute("eaas.attempt", attempt)

                try:
                    exec_result = fn()
                except (TransientStageError, TimeoutError, ConnectionError) as exc:
                    latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
                    span.set_attribute("stage_latency_ms", latency_ms)
                    span.set_attribute("tokens_used", 0)
                    span.set_attribute("cost_usd", 0.0)
                    span.record_exception(exc)
                    span.set_status(Status(StatusCode.ERROR, str(exc)))

                    last_error = exc
                    metric_attrs = {
                        "pod_id": state.pod_id,
                        "agent_role": agent_role,
                        "stage": stage.value,
                    }
                    self._stage_latency_hist.record(latency_ms, attributes=metric_attrs)

                    if attempt < self.retry_policy.max_attempts:
                        self._retry_counter.add(1, attributes=metric_attrs)
                        delay = self.retry_policy.delay_for_attempt(attempt)
                        span.set_attribute("eaas.retry_backoff_seconds", delay)
                        self._sleep(delay)
                        continue
                    raise
                except PolicyViolationError as exc:
                    latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
                    span.set_attribute("stage_latency_ms", latency_ms)
                    span.set_attribute("tokens_used", 0)
                    span.set_attribute("cost_usd", 0.0)
                    span.record_exception(exc)
                    span.set_status(Status(StatusCode.ERROR, str(exc)))
                    raise

                latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
                span.set_attribute("stage_latency_ms", latency_ms)
                span.set_attribute("tokens_used", exec_result.tokens_used)
                span.set_attribute("cost_usd", exec_result.cost_usd)
                span.set_status(Status(StatusCode.OK))

                metric_attrs = {
                    "pod_id": state.pod_id,
                    "agent_role": agent_role,
                    "stage": stage.value,
                }
                self._stage_latency_hist.record(latency_ms, attributes=metric_attrs)
                self._tokens_counter.add(exec_result.tokens_used, attributes=metric_attrs)
                self._cost_counter.add(exec_result.cost_usd, attributes=metric_attrs)

                telemetry_entry = AgentTelemetry(
                    pod_id=state.pod_id,
                    agent_role=agent_role,
                    stage=stage.value,
                    stage_latency_ms=latency_ms,
                    tokens_used=exec_result.tokens_used,
                    cost_usd=exec_result.cost_usd,
                    attempt=attempt,
                    status="ok",
                )
                state.telemetry.append(telemetry_entry)
                state.total_tokens_used += exec_result.tokens_used
                state.total_cost_usd = round(state.total_cost_usd + exec_result.cost_usd, 6)
                state.updated_at = utc_now()
                return exec_result

        assert last_error is not None
        raise last_error

    @staticmethod
    def _transition(state: PodState, to_status: PodStatus, stage: WorkflowStage, note: str) -> None:
        transition = StageTransition(
            from_status=state.status,
            to_status=to_status,
            stage=stage,
            note=note,
        )
        state.status = to_status
        state.current_stage = stage
        state.history.append(transition)
        state.updated_at = utc_now()
