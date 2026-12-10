resource "aws_kms_key" "signing_legacy" {
  customer_master_key_spec = "RSA_2048"
}

resource "aws_kms_key" "signing_pq" {
  customer_master_key_spec = "ML_DSA_65"
}
