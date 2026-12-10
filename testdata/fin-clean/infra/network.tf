resource "aws_vpc" "prod" {
  cidr_block = "10.10.0.0/16"
}

resource "aws_vpc" "staging" {
  cidr_block = "10.20.0.0/16"
}

# Not peered with production: the only link is to the shared-services VPC.
resource "aws_vpc_peering_connection" "staging_to_shared" {
  vpc_id      = aws_vpc.staging.id
  peer_vpc_id = aws_vpc.shared.id
}

resource "aws_route" "staging_default" {
  route_table_id         = aws_route_table.staging.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.staging.id
}

resource "aws_security_group" "staging_web" {
  name   = "staging-web"
  vpc_id = aws_vpc.staging.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "prod_web" {
  name   = "prod-web"
  vpc_id = aws_vpc.prod.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# A product catalogue is not production.
resource "aws_dynamodb_table" "staging_catalogue" {
  name     = "staging-product-catalogue"
  hash_key = "product_id"
}
