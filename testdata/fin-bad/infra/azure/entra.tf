resource "azuread_application_password" "ci" {
  application_id = azuread_application.ci.id
  display_name   = "ci-secret"
  end_date       = "2099-12-31T23:59:59Z"
}

resource "azuread_service_principal_password" "reporting" {
  service_principal_id = azuread_service_principal.reporting.id
  display_name         = "reporting"
}

resource "azuread_app_role_assignment" "mail" {
  app_role_id         = azuread_service_principal.msgraph.app_role_ids["Mail.ReadWrite"] # FINMARK580
  principal_object_id = azuread_service_principal.reporting.object_id
  resource_object_id  = azuread_service_principal.msgraph.object_id
}
