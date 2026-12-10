resource "aws_vpc_peering_connection" "staging_to_prod" {
  vpc_id      = aws_vpc.staging.id
  peer_vpc_id = aws_vpc.prod.id
}
resource "aws_security_group" "staging_web" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
