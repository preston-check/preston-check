# Vendor role: trusts the vendor root, but only with an external id.
resource "aws_iam_role" "vendor_access" {
  name = "vendor-access"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::111122223333:root"
        }
        Condition = {
          StringEquals = { "sts:ExternalId" = "fixture-external-id" }
        }
      },
    ]
  })
}

# Service principals are not another account.
data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# Public read on a bucket is a different problem and has no AssumeRole.
data "aws_iam_policy_document" "public_assets" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::fixture-public-assets/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}
