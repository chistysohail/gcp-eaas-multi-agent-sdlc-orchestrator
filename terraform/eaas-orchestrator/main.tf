locals {
  common_labels = merge(var.labels, {
    environment = var.environment
  })

  artifact_bucket_name = "${var.artifact_bucket_prefix}-${var.project_id}"

  required_apis = toset([
    "artifactregistry.googleapis.com",
    "firestore.googleapis.com",
    "iam.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "pubsub.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
    "workflowexecutions.googleapis.com",
    "workflows.googleapis.com",
  ])
}

# ------------------------------------------------------------------------------
# Required GCP APIs
# ------------------------------------------------------------------------------
resource "google_project_service" "enabled_apis" {
  for_each = local.required_apis

  project                    = var.project_id
  service                    = each.value
  disable_on_destroy         = false
  disable_dependent_services = false
}

# ------------------------------------------------------------------------------
# Least-Privilege Service Account (eaas-pod-sa)
# ------------------------------------------------------------------------------
resource "google_service_account" "eaas_pod_sa" {
  project      = var.project_id
  account_id   = var.service_account_id
  display_name = "EaaS Multi-Agent SDLC Pod Service Account"
  description  = "Least-privilege identity for Cloud Run agent pods and Cloud Workflows SDLC orchestration."

  depends_on = [google_project_service.enabled_apis]
}

resource "google_project_iam_member" "eaas_pod_sa_project_roles" {
  for_each = toset([
    "roles/datastore.user",
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
  ])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.eaas_pod_sa.email}"
}

# ------------------------------------------------------------------------------
# Secret Manager Bindings (ANTHROPIC_API_KEY, GITHUB_TOKEN)
# Note: Secret versions are populated out-of-band; no secret values live in IaC.
# ------------------------------------------------------------------------------
resource "google_secret_manager_secret" "anthropic_api_key" {
  project   = var.project_id
  secret_id = var.anthropic_secret_id
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret" "github_token" {
  project   = var.project_id
  secret_id = var.github_token_secret_id
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_iam_member" "eaas_pod_anthropic_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.anthropic_api_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.eaas_pod_sa.email}"
}

resource "google_secret_manager_secret_iam_member" "eaas_pod_github_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.github_token.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.eaas_pod_sa.email}"
}

# ------------------------------------------------------------------------------
# Firestore Native Database (Agent Pod State & HITL Checkpoints)
# ------------------------------------------------------------------------------
resource "google_firestore_database" "eaas_sdlc_state" {
  project                     = var.project_id
  name                        = var.firestore_database_id
  location_id                 = var.region
  type                        = "FIRESTORE_NATIVE"
  concurrency_mode            = "OPTIMISTIC"
  app_engine_integration_mode = "DISABLED"
  delete_protection_state     = "DELETE_PROTECTION_DISABLED"
  deletion_policy             = "DELETE"

  depends_on = [google_project_service.enabled_apis]
}

# ------------------------------------------------------------------------------
# GCS Artifact Bucket (eaas-sdlc-artifacts)
# ------------------------------------------------------------------------------
resource "google_storage_bucket" "eaas_sdlc_artifacts" {
  project                     = var.project_id
  name                        = local.artifact_bucket_name
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.force_destroy_bucket
  labels                      = local.common_labels

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      age = var.artifact_retention_days
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_storage_bucket_iam_member" "eaas_pod_artifacts_admin" {
  bucket = google_storage_bucket.eaas_sdlc_artifacts.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.eaas_pod_sa.email}"
}

# ------------------------------------------------------------------------------
# Pub/Sub Event Topic & Resilient Subscription (eaas-pod-events)
# ------------------------------------------------------------------------------
resource "google_pubsub_topic" "eaas_pod_events" {
  project                    = var.project_id
  name                       = var.pubsub_topic_name
  message_retention_duration = "86400s"
  labels                     = local.common_labels

  depends_on = [google_project_service.enabled_apis]
}

resource "google_pubsub_topic" "eaas_pod_events_dlq" {
  project                    = var.project_id
  name                       = "${var.pubsub_topic_name}-dlq"
  message_retention_duration = "604800s"
  labels                     = local.common_labels

  depends_on = [google_project_service.enabled_apis]
}

resource "google_pubsub_subscription" "eaas_pod_events_audit_sub" {
  project                    = var.project_id
  name                       = "${var.pubsub_topic_name}-audit-sub"
  topic                      = google_pubsub_topic.eaas_pod_events.id
  ack_deadline_seconds       = 30
  message_retention_duration = "86400s"
  labels                     = local.common_labels

  retry_policy {
    minimum_backoff = "10s"
    maximum_backoff = "300s"
  }

  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.eaas_pod_events_dlq.id
    max_delivery_attempts = 5
  }
}

resource "google_pubsub_topic_iam_member" "eaas_pod_events_publisher" {
  project = var.project_id
  topic   = google_pubsub_topic.eaas_pod_events.name
  role    = "roles/pubsub.publisher"
  member  = "serviceAccount:${google_service_account.eaas_pod_sa.email}"
}

# ------------------------------------------------------------------------------
# Cloud Run v2 Scale-to-Zero Service (eaas-agent-pod-service)
# ------------------------------------------------------------------------------
resource "google_cloud_run_v2_service" "eaas_agent_pod" {
  project             = var.project_id
  name                = var.cloud_run_service_name
  location            = var.region
  description         = "Scale-to-zero multi-agent SDLC pod execution runtime."
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false
  labels              = local.common_labels

  template {
    service_account                  = google_service_account.eaas_pod_sa.email
    timeout                          = "300s"
    max_instance_request_concurrency = 10

    scaling {
      min_instance_count = var.cloud_run_min_instances
      max_instance_count = var.cloud_run_max_instances
    }

    containers {
      name  = "eaas-agent-pod"
      image = var.cloud_run_image

      ports {
        container_port = 8080
      }

      resources {
        cpu_idle          = true
        startup_cpu_boost = true
        limits = {
          cpu    = var.cloud_run_cpu
          memory = var.cloud_run_memory
        }
      }

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }

      env {
        name  = "GCP_REGION"
        value = var.region
      }

      env {
        name  = "ENVIRONMENT"
        value = var.environment
      }

      env {
        name  = "FIRESTORE_DATABASE"
        value = google_firestore_database.eaas_sdlc_state.name
      }

      env {
        name  = "ARTIFACT_BUCKET"
        value = google_storage_bucket.eaas_sdlc_artifacts.name
      }

      env {
        name  = "PUBSUB_TOPIC"
        value = google_pubsub_topic.eaas_pod_events.id
      }

      env {
        name = "ANTHROPIC_API_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.anthropic_api_key.secret_id
            version = "latest"
          }
        }
      }

      env {
        name = "GITHUB_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.github_token.secret_id
            version = "latest"
          }
        }
      }

      startup_probe {
        initial_delay_seconds = 5
        timeout_seconds       = 5
        period_seconds        = 10
        failure_threshold     = 3
        http_get {
          path = "/healthz"
        }
      }

      liveness_probe {
        initial_delay_seconds = 15
        timeout_seconds       = 5
        period_seconds        = 30
        failure_threshold     = 3
        http_get {
          path = "/healthz"
        }
      }
    }
  }

  depends_on = [
    google_project_service.enabled_apis,
    google_secret_manager_secret_iam_member.eaas_pod_anthropic_accessor,
    google_secret_manager_secret_iam_member.eaas_pod_github_accessor,
  ]
}

# Restrict invocation to the least-privilege pod/workflow service account (no allUsers).
resource "google_cloud_run_v2_service_iam_member" "eaas_workflow_run_invoker" {
  project  = var.project_id
  location = google_cloud_run_v2_service.eaas_agent_pod.location
  name     = google_cloud_run_v2_service.eaas_agent_pod.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.eaas_pod_sa.email}"
}

# ------------------------------------------------------------------------------
# GCP Cloud Workflows (eaas-sdlc-pod-workflow)
# Orchestrates: Requirements/ADR -> Code/Test Synthesis -> Policy & Security Gate -> Human Approval Webhook
# ------------------------------------------------------------------------------
resource "google_workflows_workflow" "eaas_sdlc_pod_workflow" {
  project         = var.project_id
  name            = var.workflow_name
  region          = var.region
  description     = "Multi-agent SDLC pod workflow: Requirements/ADR -> Code/Test Synthesis -> Policy & Security Gate -> Human Approval Webhook."
  service_account = google_service_account.eaas_pod_sa.id
  call_log_level  = var.workflow_call_log_level
  labels          = local.common_labels

  user_env_vars = {
    POD_SERVICE_URL          = google_cloud_run_v2_service.eaas_agent_pod.uri
    ARTIFACT_BUCKET          = google_storage_bucket.eaas_sdlc_artifacts.name
    PUBSUB_TOPIC             = google_pubsub_topic.eaas_pod_events.id
    FIRESTORE_DATABASE       = google_firestore_database.eaas_sdlc_state.name
    APPROVAL_TIMEOUT_SECONDS = tostring(var.approval_timeout_seconds)
  }

  source_contents = <<-YAML
    main:
      params: [input]
      steps:
        - init:
            assign:
              - pod_url: $${sys.get_env("POD_SERVICE_URL")}
              - pubsub_topic: $${sys.get_env("PUBSUB_TOPIC")}
              - artifact_bucket: $${sys.get_env("ARTIFACT_BUCKET")}
              - approval_timeout: $${int(sys.get_env("APPROVAL_TIMEOUT_SECONDS"))}
              - run_id: $${sys.get_env("GOOGLE_CLOUD_WORKFLOW_EXECUTION_ID")}
              - repo: $${default(map.get(input, "repo"), "unknown/repo")}
              - requirement: $${default(map.get(input, "requirement"), "")}

        - emit_workflow_started:
            call: publish_stage_event
            args:
              topic: $${pubsub_topic}
              run_id: $${run_id}
              stage: "WORKFLOW_STARTED"
              status: "IN_PROGRESS"
              details:
                repo: $${repo}

        # Stage 1: Requirements & Architecture Decision Record (ADR) Agent
        - stage_requirements_adr:
            try:
              call: http.post
              args:
                url: $${pod_url + "/v1/stages/requirements-adr"}
                auth:
                  type: OIDC
                  audience: $${pod_url}
                body:
                  run_id: $${run_id}
                  repo: $${repo}
                  requirement: $${requirement}
                  artifact_bucket: $${artifact_bucket}
                timeout: 180
              result: adr_response
            retry: $${http.default_retry}

        - emit_adr_completed:
            call: publish_stage_event
            args:
              topic: $${pubsub_topic}
              run_id: $${run_id}
              stage: "REQUIREMENTS_ADR"
              status: "COMPLETED"
              details:
                adr_uri: $${default(map.get(adr_response.body, "adr_uri"), "")}

        # Stage 2: Code & Unit Test Synthesis Agent
        - stage_code_test_synthesis:
            try:
              call: http.post
              args:
                url: $${pod_url + "/v1/stages/code-test-synthesis"}
                auth:
                  type: OIDC
                  audience: $${pod_url}
                body:
                  run_id: $${run_id}
                  repo: $${repo}
                  adr_payload: $${adr_response.body}
                  artifact_bucket: $${artifact_bucket}
                timeout: 300
              result: synthesis_response
            retry: $${http.default_retry}

        - emit_synthesis_completed:
            call: publish_stage_event
            args:
              topic: $${pubsub_topic}
              run_id: $${run_id}
              stage: "CODE_TEST_SYNTHESIS"
              status: "COMPLETED"
              details:
                patch_uri: $${default(map.get(synthesis_response.body, "patch_uri"), "")}

        # Stage 3: Policy & Security Gate Agent (SAST, Secret Scan, OPA/Policy)
        - stage_policy_security_gate:
            try:
              call: http.post
              args:
                url: $${pod_url + "/v1/stages/policy-security-gate"}
                auth:
                  type: OIDC
                  audience: $${pod_url}
                body:
                  run_id: $${run_id}
                  repo: $${repo}
                  synthesis_payload: $${synthesis_response.body}
                  artifact_bucket: $${artifact_bucket}
                timeout: 180
              result: security_response
            retry: $${http.default_retry}

        - evaluate_security_gate:
            switch:
              - condition: $${default(map.get(security_response.body, "passed"), false) == false}
                next: handle_security_gate_failure
            next: emit_security_gate_passed

        - handle_security_gate_failure:
            steps:
              - emit_security_failed:
                  call: publish_stage_event
                  args:
                    topic: $${pubsub_topic}
                    run_id: $${run_id}
                    stage: "POLICY_SECURITY_GATE"
                    status: "BLOCKED"
                    details:
                      findings: $${default(map.get(security_response.body, "findings"), [])}
              - return_blocked:
                  return:
                    run_id: $${run_id}
                    status: "BLOCKED_BY_SECURITY_GATE"
                    security_report: $${security_response.body}

        - emit_security_gate_passed:
            call: publish_stage_event
            args:
              topic: $${pubsub_topic}
              run_id: $${run_id}
              stage: "POLICY_SECURITY_GATE"
              status: "PASSED"
              details:
                report_uri: $${default(map.get(security_response.body, "report_uri"), "")}

        # Stage 4: Human-in-the-Loop (HITL) Approval Webhook Callback
        - create_approval_callback:
            call: events.create_callback_endpoint
            args:
              http_callback_method: "POST"
            result: callback_details

        - notify_human_approver:
            try:
              call: http.post
              args:
                url: $${pod_url + "/v1/stages/human-approval/request"}
                auth:
                  type: OIDC
                  audience: $${pod_url}
                body:
                  run_id: $${run_id}
                  repo: $${repo}
                  callback_url: $${callback_details.url}
                  adr_payload: $${adr_response.body}
                  synthesis_payload: $${synthesis_response.body}
                  security_payload: $${security_response.body}
                timeout: 60
              result: approval_dispatch
            retry: $${http.default_retry}

        - emit_awaiting_approval:
            call: publish_stage_event
            args:
              topic: $${pubsub_topic}
              run_id: $${run_id}
              stage: "HUMAN_APPROVAL_WEBHOOK"
              status: "AWAITING_APPROVAL"
              details:
                callback_endpoint_created: true

        - await_human_approval:
            call: events.await_callback
            args:
              callback: $${callback_details}
              timeout: $${approval_timeout}
            result: approval_callback

        - evaluate_human_decision:
            switch:
              - condition: $${default(map.get(approval_callback.http_request.body, "decision"), "rejected") == "approved"}
                next: finalize_approved_pr
            next: handle_human_rejection

        - finalize_approved_pr:
            steps:
              - call_finalize:
                  try:
                    call: http.post
                    args:
                      url: $${pod_url + "/v1/stages/finalize"}
                      auth:
                        type: OIDC
                        audience: $${pod_url}
                      body:
                        run_id: $${run_id}
                        repo: $${repo}
                        approver: $${default(map.get(approval_callback.http_request.body, "approver"), "unknown")}
                        synthesis_payload: $${synthesis_response.body}
                      timeout: 120
                    result: finalize_response
                  retry: $${http.default_retry}
              - emit_workflow_approved:
                  call: publish_stage_event
                  args:
                    topic: $${pubsub_topic}
                    run_id: $${run_id}
                    stage: "WORKFLOW_COMPLETED"
                    status: "APPROVED"
                    details:
                      pr_url: $${default(map.get(finalize_response.body, "pr_url"), "")}
              - return_approved:
                  return:
                    run_id: $${run_id}
                    status: "APPROVED_AND_FINALIZED"
                    result: $${finalize_response.body}

        - handle_human_rejection:
            steps:
              - emit_workflow_rejected:
                  call: publish_stage_event
                  args:
                    topic: $${pubsub_topic}
                    run_id: $${run_id}
                    stage: "HUMAN_APPROVAL_WEBHOOK"
                    status: "REJECTED"
                    details:
                      reason: $${default(map.get(approval_callback.http_request.body, "reason"), "Rejected by approver")}
              - return_rejected:
                  return:
                    run_id: $${run_id}
                    status: "REJECTED_BY_HUMAN"
                    decision_payload: $${approval_callback.http_request.body}

    publish_stage_event:
      params: [topic, run_id, stage, status, details]
      steps:
        - encode_payload:
            assign:
              - event_payload:
                  run_id: $${run_id}
                  stage: $${stage}
                  status: $${status}
                  details: $${details}
                  timestamp: $${sys.now()}
        - pubsub_publish:
            call: googleapis.pubsub.v1.projects.topics.publish
            args:
              topic: $${topic}
              body:
                messages:
                  - data: $${base64.encode(json.encode(event_payload))}
                    attributes:
                      run_id: $${run_id}
                      stage: $${stage}
                      status: $${status}
  YAML

  depends_on = [
    google_project_service.enabled_apis,
    google_cloud_run_v2_service_iam_member.eaas_workflow_run_invoker,
    google_pubsub_topic_iam_member.eaas_pod_events_publisher,
  ]
}
