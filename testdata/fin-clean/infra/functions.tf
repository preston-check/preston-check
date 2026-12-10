resource "aws_lambda_function" "settle" {
  function_name = "settle-payments"
  runtime       = "nodejs20.x"
  handler       = "index.handler"
  role          = aws_iam_role.settle.arn

  environment {
    variables = {
      LOG_LEVEL       = "info"
      TABLE_NAME      = "payments"
      PARTITION_KEY   = "pk"
      DB_SECRET_ARN   = aws_secretsmanager_secret.db.arn
      KMS_KEY_ID      = aws_kms_key.settle.key_id
    }
  }
}
