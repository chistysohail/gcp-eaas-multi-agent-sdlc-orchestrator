<img width="1344" height="756" alt="gcp project 133" src="https://github.com/user-attachments/assets/b8fab412-b316-4bf3-8c29-8888305a8712" />

# GCP EaaS Multi-Agent SDLC Orchestrator

## Plain-English Overview

**GCP EaaS (Engineering-as-a-Service) Multi-Agent SDLC Orchestrator** is a governed, stateful multi-agent software delivery platform built for Google Cloud. You submit a Product Requirements Document (PRD) and target repository; a deterministic workflow coordinates four specialized agents inside a scale-to-zero Cloud Run pod:

1. **Architect Agent** — produces an Architecture Decision Record (ADR), an OpenAPI 3.1.0 contract, and a Mermaid sequence diagram.
2. **Builder Agent** — synthesizes Python (`pytest`) or Java (`JUnit 5`) service code, unit tests, and proposed tool actions.
3. **Security Policy Gate Agent** — scans and redacts secrets in place, enforces strict read vs. write/deploy tool allowlists, and pauses any mutating action behind an **MCP-compatible HMAC-SHA256 step-up approval challenge** (`WAITING_APPROVAL`).
4. **Release Manager Agent** — verifies signed human approval (refusing any bypass) and packages an immutable, SHA-256 checksummed sprint delivery bundle with OpenTelemetry spans and cost/token metrics.

No repository write or deployment can run without a verified human signature, and all GCP infrastructure is designed to scale to zero (`max_instance_count = 2`, no NAT Gateway, no GKE, no Cloud Composer).

---

## Architecture

### ASCII Flow Diagram

```text
+---------------+     +------------------+     +------------------------------------------------------+
|  Client Spec  | --> | Cloud Workflows  | --> |                  EaaS Agent Pod                      |
| (PRD / Repo)  |     |  (OIDC Auth &    |     |  [ Architect -> Builder -> Security Policy Gate ->   |
+---------------+     |   Stage Graph)   |     |    Release Manager ]  (Cloud Run v2, max_inst = 2)   |
                      +--------+---------+     +--------------------------+---------------------------+
                               |                                          |
                               | Pause / Resume                           | Privileged write/deploy
                               | Webhook Callback                         | emits signed challenge
                               v                                          v
                      +-------------------------------------------------------------------------------+
                      |                       MCP Step-Up Approval Gate                               |
                      |   HMAC-SHA256 Signature + Nonce + Clock-Skew / TTL Verification (HITL)        |
                      +---------------------------------------+---------------------------------------+
                                                              |
                                                              | Verified APPROVED -> Resume Release
                                                              v
                      +-------------------------------------------------------------------------------+
                      |                   Artifact Bucket & OpenTelemetry                             |
                      |  GCS Versioned Delivery Bundles | Firestore State | Pub/Sub Audit + DLQ | OTel|
                      +-------------------------------------------------------------------------------+
```

### Mermaid Diagram

```mermaid
flowchart LR
    Client["Client Spec (PRD / Repo)"] --> WF["Cloud Workflows\n(eaas-sdlc-pod-workflow)"]
    WF -->|OIDC HTTP| Pod

    subgraph Pod["EaaS Agent Pod (Cloud Run v2, scale-to-zero, max=2)"]
        direction LR
        Arch["Architect\nADR + OpenAPI 3.1"] --> Build["Builder\nPython/Java + Tests"]
        Build --> Sec["Security Policy Gate\nAllowlists + Redaction"]
        Sec --> Rel["Release Manager\nSHA-256 Bundle"]
    end

    Sec -->|Write / Deploy Action| MCP["MCP Step-Up Approval\nHMAC-SHA256 + Nonce"]
    MCP -->|Signed Approval| Rel
    Pod --> State["Firestore Native\nPod Checkpoints"]
    Rel --> GCS["GCS Artifact Bucket\nVersioned Bundles"]
    Pod --> OTel["OpenTelemetry\nSpans, Tokens, Cost"]
    WF --> PubSub["Pub/Sub Events + DLQ"]
    SM["Secret Manager\nANTHROPIC_API_KEY / GITHUB_TOKEN"] -.->|Runtime Injection| Pod
```

---

## Repository Structure

```text
.
├── Dockerfile                         # Non-root Python 3.12 Cloud Run container (port 8080)
├── cloudbuild.yaml                    # DevSecOps pipeline: pytest -> docker build -> Trivy -> AR push
├── .github/workflows/ci.yml           # GitHub Actions CI: pytest -v & terraform validate
├── pyproject.toml                     # Package metadata and pytest config
├── requirements.txt                   # Python runtime & test dependencies
├── src/eaas_orchestrator/
│   ├── app.py                         # FastAPI service (/healthz, /v1/pods/run, /approve, /{pod_id})
│   ├── agents.py                      # Architect, Builder, SecurityGate (MCP HMAC), ReleaseManager
│   ├── workflow_engine.py             # Deterministic state machine, exponential backoff, OTel
│   └── models.py                      # Pydantic domain & state-transition schemas
├── tests/
│   └── test_eaas_orchestrator.py      # End-to-end, security gate, retry, and OTel unit tests
├── terraform/eaas-orchestrator/       # Scale-to-zero GCP IaC landing zone
└── docs/
    ├── INTERVIEW_NOTES.md             # Trade-offs, security model, failure handling
    └── evidence/                      # Committed pytest & terraform validate logs
```

---

## Zero-Cost Local Verification Commands

All unit tests, FastAPI runtime checks, and Terraform validations run **100% locally at $0 GCP cost** (no `terraform apply` or cloud provisioning required).

### 1. Python Setup & Test Suite

```bash
source ~/venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

### 2. Local FastAPI Smoke Test

```bash
source ~/venv/bin/activate
uvicorn eaas_orchestrator.app:app --host 127.0.0.1 --port 8080
```

In a second terminal:

```bash
curl -s http://127.0.0.1:8080/healthz
```

Run a pod (defaults to write/deploy actions and pauses in `WAITING_APPROVAL`):

```bash
curl -s -X POST http://127.0.0.1:8080/v1/pods/run \
  -H "Content-Type: application/json" \
  -d '{
    "prd": "# PRD: Invoice Reconciler\n- Expose REST endpoints to create and list invoices.",
    "repo": "chistysohail/invoice-reconciler",
    "sprint": "sprint-01",
    "target_language": "python"
  }' | python -m json.tool
```

### 3. Terraform Static Validation (Zero-Cost, No Backend/Apply)

```bash
cd terraform/eaas-orchestrator
terraform init -backend=false
terraform validate
```

### 4. Local Container Build (Optional)

```bash
docker build -t eaas-agent-pod-service:local .
```

---

## DevSecOps & CI/CD

- **GitHub Actions** ([.github/workflows/ci.yml](.github/workflows/ci.yml)): runs `pytest -v` and `terraform init -backend=false && terraform validate` on every push to `main` and pull request.
- **Cloud Build** ([cloudbuild.yaml](cloudbuild.yaml)): executes `pytest -v` -> `docker build` -> `trivy image` (fails build on unignored `HIGH`/`CRITICAL` CVEs) -> pushes verified images to GCP Artifact Registry.

---

## GCP Deployment & Cost Cleanup

> **Cost Guardrails:** Cloud Run scales to zero (`min_instance_count = 0`, `max_instance_count = 2`), uses no NAT Gateway, no GKE cluster, and no Cloud Composer. Secrets (`ANTHROPIC_API_KEY`, `GITHUB_TOKEN`) are injected from Secret Manager and never stored in code or Terraform state.

If you choose to deploy the Terraform landing zone to GCP project `project-05778878-b8ca-4804-b1f`:

```bash
cd terraform/eaas-orchestrator
terraform init
terraform plan -var="project_id=project-05778878-b8ca-4804-b1f"
terraform apply -var="project_id=project-05778878-b8ca-4804-b1f"
```

**Tear down all billable resources immediately after testing:**

```bash
cd terraform/eaas-orchestrator
terraform destroy -var="project_id=project-05778878-b8ca-4804-b1f"
```

---

## Evidence & Design Notes

- [docs/INTERVIEW_NOTES.md](docs/INTERVIEW_NOTES.md) — architecture trade-offs, IAM & Secret Manager posture, MCP step-up security, and failure handling.
- [docs/evidence/pytest.log](docs/evidence/pytest.log) — verified `pytest -v` output.
- [docs/evidence/terraform-validate.log](docs/evidence/terraform-validate.log) — verified `terraform init -backend=false && terraform validate` output.
