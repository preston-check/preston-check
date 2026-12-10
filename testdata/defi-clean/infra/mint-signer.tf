# Fixture for the P-392 test: the signing key of a mint service role, usable only by that role.
resource "aws_kms_key" "mint_signer" {
  description              = "mint service role signing key"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_SECG_P256K1"
}

data "aws_iam_policy_document" "mint_signer" {
  statement {
    actions   = ["kms:Sign"]
    resources = [aws_kms_key.mint_signer.arn]

    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalArn"
      values   = [aws_iam_role.mint_service.arn]
    }
  }
}
