output "project_id" {
  description = "Target GCP project ID."
  value       = var.project_id
}

output "region" {
  description = "Primary GCP region for the EaaS orchestrator landing zone."
  value       = var.region
}

output "service_account_email" {
  description = "Email of the least-privilege EaaS pod and workflow service account."
  value       = google_service_account.eaas_pod_sa.email
}

output "workflow_id" {
  description = "Fully qualified resource ID of the Cloud Workflows SDLC orchestrator."
  value       = google_workflows_workflow.eaas_sdlc_pod_workflow.id
}

output "workflow_name" {
  description = "Name of the Cloud Workflows SDLC orchestrator."
  value       = google_workflows_workflow.eaas_sdlc_pod_workflow.name
}

output "cloud_run_service_name" {
  description = "Name of the Cloud Run v2 agent pod service."
  value       = google_cloud_run_v2_service.eaas_agent_pod.name
}

output "cloud_run_service_uri" {
  description = "HTTPS endpoint URI of the Cloud Run v2 agent pod service."
  value       = google_cloud_run_v2_service.eaas_agent_pod.uri
}

output "firestore_database_name" {
  description = "Firestore Native database ID used for agent pod state and HITL checkpoints."
  value       = google_firestore_database.eaas_sdlc_state.name
}

output "artifact_bucket_name" {
  description = "GCS bucket name for SDLC artifacts (ADRs, patches, test reports, security evidence)."
  value       = google_storage_bucket.eaas_sdlc_artifacts.name
}

output "artifact_bucket_url" {
  description = "GCS gs:// URL for SDLC artifacts."
  value       = google_storage_bucket.eaas_sdlc_artifacts.url
}

output "pubsub_topic_id" {
  description = "Fully qualified resource ID of the Pub/Sub event topic."
  value       = google_pubsub_topic.eaas_pod_events.id
}

output "pubsub_dlq_topic_id" {
  description = "Fully qualified resource ID of the Pub/Sub dead-letter topic."
  value       = google_pubsub_topic.eaas_pod_events_dlq.id
}

output "secret_manager_secret_ids" {
  description = "Map of Secret Manager secret resource IDs bound to the EaaS pod service."
  value = {
    anthropic_api_key = google_secret_manager_secret.anthropic_api_key.id
    github_token      = google_secret_manager_secret.github_token.id
  }
}
