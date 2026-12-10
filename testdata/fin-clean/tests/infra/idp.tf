resource "okta_policy_rule_signon" "t" {
  mfa_required = false
}
resource "auth0_guardian" "t" {
  policy = "never"
}
