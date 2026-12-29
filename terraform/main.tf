terraform {
  required_version = ">= 1.7.0"
  required_providers {
    google = { source = "hashicorp/google", version = "~> 6.0" }
  }
}

variable "project_id" { type = string }
variable "region" { type = string, default = "us-central1" }

provider "google" {
  project = var.project_id
  region  = var.region
}

resource "google_project_service" "apis" {
  for_each = toset([
    "aiplatform.googleapis.com", "run.googleapis.com", "secretmanager.googleapis.com",
    "dlp.googleapis.com", "cloudtrace.googleapis.com", "logging.googleapis.com"
  ])
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "abp_sa" {
  account_id   = "exec-abp-lite-sa"
  display_name = "Exec ABP Lite Keyless Runtime SA"
  depends_on   = [google_project_service.apis]
}

resource "google_project_iam_member" "roles" {
  for_each = toset(["roles/aiplatform.user", "roles/dlp.user", "roles/cloudtrace.agent", "roles/logging.logWriter"])
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.abp_sa.email}"
}

resource "google_secret_manager_secret" "api_key" {
  secret_id  = "exec-abp-lite-api-key"
  replication { auto {} }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_iam_member" "accessor" {
  secret_id = google_secret_manager_secret.api_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.abp_sa.email}"
}

resource "google_storage_bucket" "artifacts" {
  name                        = "${var.project_id}-exec-abp-lite"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
}
