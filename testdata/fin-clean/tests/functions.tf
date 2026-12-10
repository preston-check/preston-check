resource "aws_lambda_function" "t" {
  environment {
    variables = {
      DB_PASSWORD = "fixture-not-a-secret"
    }
  }
}
