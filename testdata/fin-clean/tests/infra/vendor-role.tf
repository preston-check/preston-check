# Test fixture that uses the flagged pattern on purpose; tests/ is excluded.
resource "aws_iam_role" "t" {
  assume_role_policy = jsonencode({
    Statement = [
      {
        Action = "sts:AssumeRole"
        Principal = {
          AWS = "arn:aws:iam::111122223333:root"
        }
      },
    ]
  })
}
resource "google_project_iam_member" "t" {
  role   = "roles/owner"
  member = "allUsers"
}
