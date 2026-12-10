resource "okta_policy_rule_signon" "admin_console" {
  name         = "admin-console"
  mfa_required = true
  mfa_prompt   = "ALWAYS"
}

resource "okta_authenticator" "webauthn" {
  name = "FIDO2 (WebAuthn)"
  key  = "webauthn"
}

# SMS exists in the org but is switched off for the payments team.
resource "okta_authenticator" "phone" {
  name   = "Phone"
  key    = "phone_number"
  status = "INACTIVE"
}

resource "okta_policy_mfa" "payments_team" {
  name        = "payments-team"
  description = "Payments operators"
  okta_sms = {
    enroll = "NOT_ALLOWED"
  }
  fido_webauthn = {
    enroll = "REQUIRED"
  }
}

resource "azuread_authentication_strength_policy" "phishing_resistant" {
  display_name         = "phishing-resistant"
  allowed_combinations = ["fido2", "windowsHelloForBusiness"]
}

resource "azuread_conditional_access_policy" "admins" {
  display_name = "admins-phishing-resistant"
  state        = "enabled"
  conditions {
    users {
      included_roles = ["62e90394-69f5-4237-9190-012177145e10"]
    }
  }
  grant_controls {
    operator                          = "OR"
    authentication_strength_policy_id = azuread_authentication_strength_policy.phishing_resistant.id
  }
}

resource "auth0_guardian" "main" {
  policy = "all-applications"
  webauthn_roaming {
    enabled           = true
    user_verification = "required"
  }
}
