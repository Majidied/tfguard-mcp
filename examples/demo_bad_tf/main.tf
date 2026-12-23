# Deliberately unsafe demo Terraform: SSH exposed to the public internet.
# Feeds tfguard-mcp content rule `deny-open-ssh-cidr` (pattern: 0.0.0.0/0).
# Safe to evaluate with:
#   tfguard-mcp check --tool terraform --cwd examples/demo_bad_tf -- plan

terraform {
  required_version = ">= 1.5"
}

resource "aws_security_group" "open_ssh" {
  name        = "demo-open-ssh"
  description = "DEMO ONLY: SSH reachable from anywhere on the internet"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}