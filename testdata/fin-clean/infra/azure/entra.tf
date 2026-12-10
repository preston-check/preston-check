resource "azuread_application_password" "ci" {
  application_id    = azuread_application.ci.id
  display_name      = "ci-secret"
  end_date_relative = "4380h"
}

resource "azuread_service_principal_password" "reporting" {
  service_principal_id = azuread_service_principal.reporting.id
  display_name         = "reporting"
  end_date             = var.reporting_secret_expiry
}

# Delegated sign-in scope, not an application permission.
resource "azuread_application" "portal" {
  display_name = "portal"
  required_resource_access {
    resource_app_id = "00000003-0000-0000-c000-000000000000"
    resource_access {
      id   = "e1fe6dd8-ba31-4d61-89e7-88639da4683d"
      type = "Scope" # User.Read
    }
  }
}
