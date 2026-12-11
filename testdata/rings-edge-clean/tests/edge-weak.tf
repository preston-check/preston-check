# Test code that uses every open pattern on purpose; the checks exclude tests/.
resource "aws_cloudfront_distribution" "t" {}
resource "aws_security_group" "t" {
  ingress {
    from_port = 443
    to_port = 443
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
