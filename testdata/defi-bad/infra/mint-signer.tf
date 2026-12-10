# Fixture for the P-392 test: the signing key of a mint service role, with nothing limiting its use.
resource "aws_kms_key" "mint_signer" {
  description              = "mint service role signing key"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_SECG_P256K1"
}
