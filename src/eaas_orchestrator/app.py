"""FastAPI service exposing the EaaS Multi-Agent SDLC Orchestrator endpoints.

Endpoints:
- POST /v1/pods/run
- POST /v1/pods/{pod_id}/approve
- GET  /v1/pods/{pod_id}
- GET  /healthz
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, status

from eaas_orchestrator.agents import ApprovalVerificationError, PolicyViolationError
from eaas_orchestrator.models import ApprovalSubmission, PodRunRequest, PodState
from eaas_orchestrator.workflow_engine import (
    InvalidPodStateError,
    PodNotFoundError,
    SDLCWorkflowEngine,
)


def create_app(engine: SDLCWorkflowEngine | None = None) -> FastAPI:
    """Create and wire the FastAPI application with an SDLCWorkflowEngine instance."""
    workflow_engine = engine or SDLCWorkflowEngine()

    api = FastAPI(
        title="EaaS Multi-Agent SDLC Orchestrator",
        version="0.1.0",
        description=(
            "Stateful multi-agent SDLC pod runtime with Architect, Builder, SecurityGate "
            "(MCP HMAC step-up approval + secret redaction + allowlists), and ReleaseManager."
        ),
    )
    api.state.workflow_engine = workflow_engine

    @api.get("/healthz")
    def healthz() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "eaas-agent-pod-service",
            "version": "0.1.0",
        }

    @api.post("/v1/pods/run", response_model=PodState)
    def run_pod(request: PodRunRequest) -> PodState:
        try:
            return workflow_engine.run_pod(request)
        except PolicyViolationError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(exc),
            ) from exc

    @api.post("/v1/pods/{pod_id}/approve", response_model=PodState)
    def approve_pod(pod_id: str, submission: ApprovalSubmission) -> PodState:
        try:
            return workflow_engine.approve_pod(pod_id, submission)
        except PodNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        except InvalidPodStateError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        except ApprovalVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(exc),
            ) from exc

    @api.get("/v1/pods/{pod_id}", response_model=PodState)
    def get_pod(pod_id: str) -> PodState:
        try:
            return workflow_engine.get_pod(pod_id)
        except PodNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    return api


app = create_app()
