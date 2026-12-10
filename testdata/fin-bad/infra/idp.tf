resource "okta_policy_rule_signon" "admin_console" {
  name         = "admin-console"
  mfa_required = false # FINMARK587
}

resource "okta_policy_mfa" "payments_team" {
  name        = "payments-team"
  description = "Payments operators"
  okta_sms = {
    enroll = "REQUIRED"
  }
}

resource "azuread_conditional_access_policy" "admins_mfa" {
  display_name = "admins-require-mfa"
  state        = "enabled"
  conditions {
    users {
      included_roles = ["62e90394-69f5-4237-9190-012177145e10"]
    }
  }
  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}

resource "azuread_authentication_strength_policy" "payments" {
  display_name = "payments"
  allowed_combinations = [
    "password,sms",
    "password,microsoftAuthenticatorPush",
  ]
}

resource "auth0_guardian" "main" {
  policy = "never"
}
