resource "aws_vpc" "prod" {
  cidr_block = "10.10.0.0/16"
}

resource "aws_vpc" "staging" {
  cidr_block = "10.20.0.0/16"
}

resource "aws_vpc_peering_connection" "staging_to_prod" {
  vpc_id      = aws_vpc.staging.id
  peer_vpc_id = aws_vpc.prod.id
  auto_accept = true
}

resource "aws_instance" "uat_batch" {
  ami       = "ami-00000000"
  subnet_id = aws_subnet.prod_private.id # FINMARK584
}

resource "aws_security_group" "staging_web" {
  name   = "staging-web"
  vpc_id = aws_vpc.staging.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
