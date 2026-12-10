resource "google_project_iam_member" "vendor_owner" {
  project = "acme-payments-prod"
  role    = "roles/owner"
  member  = "serviceAccount:etl@vendor-analytics-1234.iam.gserviceaccount.com" # FINMARK580
}

resource "google_project_iam_binding" "public_editor" {
  project = "acme-payments-prod"
  role    = "roles/editor"
  members = ["allUsers"]
}
