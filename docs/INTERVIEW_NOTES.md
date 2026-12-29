# Architecture & Interview Notes — GCP EaaS Multi-Agent SDLC Orchestrator

## 1. Architecture Trade-offs

| Decision | Chosen Approach | Alternative Considered | Rationale |
|---|---|---|---|
| **Workflow Orchestration** | **Cloud Workflows + Deterministic Python State Machine** | Free-form autonomous agent loops or Cloud Composer | Deterministic stage transitions (`ARCHITECT -> BUILDER -> SECURITY_GATE -> HUMAN_APPROVAL -> RELEASE_MANAGER`) prevent runaway token spend, support native webhook callbacks for HITL pause/resume, and avoid Composer idle VM costs. |
| **Compute Runtime** | **Cloud Run v2 (`min=0`, `max=2`, `cpu_idle=true`)** | GKE Autopilot / Compute Engine | Scale-to-zero eliminates idle compute charges while keeping per-request isolation and built-in OIDC service-to-service auth. |
| **State & Audit Persistence** | **Firestore Native + GCS Versioned Bucket + Pub/Sub (with DLQ)** | Cloud SQL | Document checkpoints match nested `PodState` JSON cleanly, scale to zero without a minimum instance fee, and decouple lifecycle audit events via Pub/Sub. |
| **Human-in-the-Loop Gate** | **MCP-compatible HMAC-SHA256 step-up challenge** | Unsigned webhook boolean | Cryptographic binding of `pod_id`, `challenge_id`, `nonce`, `timestamp`, `approver`, `decision`, and `payload_digest` prevents replay, tampering, and unauthorized write/deploy execution. |

---

## 2. Security Posture (IAM, Secret Manager, Policy Gate)

- **Least-Privilege Service Account (`eaas-pod-sa`)**:
  - Granted only scoped roles: `roles/datastore.user`, `roles/logging.logWriter`, `roles/monitoring.metricWriter`, bucket-scoped `roles/storage.objectAdmin`, topic-scoped `roles/pubsub.publisher`, and secret-scoped `roles/secretmanager.secretAccessor`.
  - Cloud Run has **no `allUsers` invoker binding**; only `eaas-pod-sa` holds `roles/run.invoker` for OIDC-authenticated calls from Cloud Workflows.
- **Secret Manager Injection**:
  - `ANTHROPIC_API_KEY` and `GITHUB_TOKEN` are declared as Secret Manager resources without values in IaC and mounted at runtime via `secret_key_ref` (`version = "latest"`).
- **Defense-in-Depth Policy Gate (`SecurityGateAgent`)**:
  - **Secret Redaction**: Scans PRDs, ADRs, generated source files, and unit tests for API keys, GitHub tokens, private keys, and inline credentials—redacting in place (`[REDACTED:<RULE>]`) so raw secrets are never persisted or logged.
  - **Tool Allowlists**: Enforces separate `READ_TOOL_ALLOWLIST` and `WRITE_DEPLOY_TOOL_ALLOWLIST`; any unlisted tool immediately transitions the pod to `BLOCKED`.
  - **Fail-Closed Release Guard**: `ReleaseManagerAgent` independently verifies `approval_record.signature_verified` whenever write/deploy actions are present, refusing execution if bypassed.
- **Supply Chain Security (`cloudbuild.yaml`)**:
  - Non-root container (`appuser`, UID `10001`), automated `pytest -v` gate, and Trivy container scan failing on unignored `HIGH`/`CRITICAL` vulnerabilities before Artifact Registry push.

---

## 3. Failure Handling & Observability

- **Transient Stage Retries**: `SDLCWorkflowEngine` wraps every agent stage in `RetryPolicy` exponential backoff (`max_attempts=3`, capped delay) for retryable failures (`TransientStageError`, `TimeoutError`, `ConnectionError`), while policy violations fail fast without retrying.
- **Cloud Workflows & Event Resilience**:
  - Workflow HTTP calls use `http.default_retry` and bounded timeouts (`60s`–`300s`).
  - HITL callbacks enforce `approval_timeout_seconds` (default `3600s`) so stalled executions terminate cleanly.
  - Pub/Sub audit subscriptions configure exponential retry backoff (`10s`–`300s`) and route poison messages to `eaas-pod-events-dlq` after 5 delivery attempts.
- **OpenTelemetry Instrumentation**:
  - Every stage emits spans (`eaas.stage.<stage>`) and metrics (`eaas.stage.latency_ms`, `eaas.agent.tokens_used`, `eaas.agent.cost_usd`, `eaas.stage.retries`) tagged with `pod_id` and `agent_role`, enabling per-sprint FinOps attribution and SLO alerting.
