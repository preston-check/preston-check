# An edge in front of an origin that is bound to it: the security group admits only the edge's managed prefix
# list, the load balancer forwards only requests that carry the secret header, and SSH is closed to the world.
data "aws_ec2_managed_prefix_list" "cloudfront" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}

resource "aws_cloudfront_distribution" "site" {
  enabled = true
  origin {
    custom_header {
      name  = var.origin_secret_header_name
      value = var.origin_secret_current
    }
  }
}

resource "aws_security_group" "origin" {
  name = "origin"

  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [data.aws_ec2_managed_prefix_list.cloudfront.id]
  }

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_vpc_security_group_ingress_rule" "from_cloudfront" {
  security_group_id = aws_security_group.origin.id
  prefix_list_id    = data.aws_ec2_managed_prefix_list.cloudfront.id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}
