# Test code that uses every weak pattern on purpose; the checks exclude tests/.
resource "aws_instance" "t" {
  ami = "ami-0123456789abcdef0"
}
resource "aws_security_group" "t" {
  egress {
    from_port = 0
    to_port = 0
    protocol = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
