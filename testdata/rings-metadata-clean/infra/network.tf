resource "aws_security_group" "narrow" {
  name = "narrow"

  # Every protocol, but only inside the private range.
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/8"]
  }

  # The world, but only HTTPS.
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # Open to the world on every protocol, but this is an ingress rule (P-605's concern, not egress).
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_vpc_security_group_egress_rule" "mirror" {
  security_group_id = aws_security_group.narrow.id
  prefix_list_id    = var.mirror_prefix_list
  ip_protocol       = "-1"
}

resource "aws_security_group_rule" "from_variable" {
  type              = "egress"
  security_group_id = aws_security_group.narrow.id
  protocol          = var.proto
  cidr_blocks       = ["0.0.0.0/0"]
}
