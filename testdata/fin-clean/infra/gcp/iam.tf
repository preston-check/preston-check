resource "google_project_iam_member" "own_deployer" {
  project = "acme-payments-prod"
  role    = "roles/editor"
  member  = "serviceAccount:deployer@acme-payments-prod.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "admins" {
  project = "acme-payments-prod"
  role    = "roles/owner"
  member  = "group:platform-admins@example.test"
}

resource "google_project_iam_member" "ci" {
  project = "acme-payments-prod"
  role    = "roles/owner"
  member  = "serviceAccount:${google_service_account.ci.email}"
}

resource "google_project_iam_member" "vendor_viewer" {
  project = "acme-payments-prod"
  role    = "roles/viewer"
  member  = "serviceAccount:etl@vendor-analytics-1234.iam.gserviceaccount.com"
}
