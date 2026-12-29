variable "project_id" {
  description = "Target GCP project ID for the EaaS Multi-Agent SDLC Orchestrator landing zone."
  type        = string
  default     = "project-05778878-b8ca-4804-b1f"
}

variable "region" {
  description = "Primary GCP region for Cloud Workflows, Cloud Run, Firestore, and GCS resources."
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment label (e.g., dev, staging, prod)."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "service_account_id" {
  description = "Account ID for the least-privilege EaaS pod and workflow service account."
  type        = string
  default     = "eaas-pod-sa"
}

variable "workflow_name" {
  description = "Name of the GCP Cloud Workflows resource orchestrating multi-agent SDLC stages."
  type        = string
  default     = "eaas-sdlc-pod-workflow"
}

variable "workflow_call_log_level" {
  description = "Logging level for Cloud Workflows step execution."
  type        = string
  default     = "LOG_ERRORS_ONLY"

  validation {
    condition     = contains(["CALL_LOG_LEVEL_UNSPECIFIED", "LOG_ALL_CALLS", "LOG_ERRORS_ONLY", "LOG_NONE"], var.workflow_call_log_level)
    error_message = "workflow_call_log_level must be a valid Cloud Workflows CallLogLevel."
  }
}

variable "cloud_run_service_name" {
  description = "Name of the scale-to-zero Cloud Run v2 agent pod service."
  type        = string
  default     = "eaas-agent-pod-service"
}

variable "cloud_run_image" {
  description = "Container image URI for the EaaS agent pod service."
  type        = string
  default     = "us-docker.pkg.dev/cloudrun/container/hello"
}

variable "cloud_run_min_instances" {
  description = "Minimum Cloud Run instances (0 for scale-to-zero cost safety)."
  type        = number
  default     = 0

  validation {
    condition     = var.cloud_run_min_instances >= 0 && var.cloud_run_min_instances <= 1
    error_message = "cloud_run_min_instances must be 0 or 1."
  }
}

variable "cloud_run_max_instances" {
  description = "Maximum Cloud Run instances (capped at 2 for portfolio cost guardrails)."
  type        = number
  default     = 2

  validation {
    condition     = var.cloud_run_max_instances >= 1 && var.cloud_run_max_instances <= 2
    error_message = "cloud_run_max_instances must be between 1 and 2."
  }
}

variable "cloud_run_cpu" {
  description = "CPU limit per Cloud Run container instance."
  type        = string
  default     = "1"
}

variable "cloud_run_memory" {
  description = "Memory limit per Cloud Run container instance."
  type        = string
  default     = "1Gi"
}

variable "firestore_database_id" {
  description = "Firestore Native database ID for storing SDLC pod state, checkpoints, and audit logs."
  type        = string
  default     = "eaas-sdlc-state"
}

variable "artifact_bucket_prefix" {
  description = "Prefix for the globally unique GCS bucket storing SDLC ADRs, diffs, test reports, and security evidence."
  type        = string
  default     = "eaas-sdlc-artifacts"
}

variable "artifact_retention_days" {
  description = "Number of days before versioned SDLC artifacts expire automatically."
  type        = number
  default     = 30
}

variable "force_destroy_bucket" {
  description = "Allow terraform destroy to delete the GCS artifact bucket even when non-empty."
  type        = bool
  default     = true
}

variable "pubsub_topic_name" {
  description = "Pub/Sub topic name for EaaS multi-agent pod lifecycle and stage events."
  type        = string
  default     = "eaas-pod-events"
}

variable "anthropic_secret_id" {
  description = "Secret Manager secret ID for the Anthropic API key."
  type        = string
  default     = "ANTHROPIC_API_KEY"
}

variable "github_token_secret_id" {
  description = "Secret Manager secret ID for the GitHub automation token."
  type        = string
  default     = "GITHUB_TOKEN"
}

variable "approval_timeout_seconds" {
  description = "Maximum seconds Cloud Workflows waits on the Human Approval Webhook callback."
  type        = number
  default     = 3600

  validation {
    condition     = var.approval_timeout_seconds >= 60 && var.approval_timeout_seconds <= 86400
    error_message = "approval_timeout_seconds must be between 60 and 86400 seconds."
  }
}

variable "labels" {
  description = "Common labels applied across all provisioned GCP resources."
  type        = map(string)
  default = {
    project    = "eaas-multi-agent-sdlc"
    managed_by = "terraform"
  }
}
