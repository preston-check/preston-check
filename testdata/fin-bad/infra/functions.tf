resource "aws_lambda_function" "settle" {
  function_name = "settle-payments"
  runtime       = "nodejs20.x"
  handler       = "index.handler"
  role          = aws_iam_role.settle.arn

  environment {
    variables = {
      LOG_LEVEL        = "info"
      DB_PASSWORD      = "fixture-not-a-secret" # FINMARK581
      PAYMENT_API_TOKEN = var.payment_api_token
    }
  }
}
