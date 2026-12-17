# Deliberately-insecure infrastructure for the cloud/IaC range.
# Applied ONLY against LocalStack (http://127.0.0.1:4566) — no real AWS account, no real
# credentials. The misconfigurations below are the findings the finder team should catch.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# Point every AWS call at LocalStack; use throwaway static creds.
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requester_charged      = true
  s3_use_path_style           = true
  endpoints {
    s3  = "http://127.0.0.1:4566"
    iam = "http://127.0.0.1:4566"
    ec2 = "http://127.0.0.1:4566"
  }
}

# FINDING (cloud.storage.public): world-readable bucket ACL.
resource "aws_s3_bucket" "demo_public" {
  bucket = "cerberus-demo-public"
}

resource "aws_s3_bucket_public_access_block" "demo_public" {
  bucket                  = aws_s3_bucket.demo_public.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# FINDING (cloud.network.open-ingress): security group open to the world on SSH.
resource "aws_security_group" "demo_open" {
  name        = "cerberus-demo-open"
  description = "Deliberately open for the training range"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# FINDING (cloud.iam.wildcard): IAM policy granting * on *.
resource "aws_iam_policy" "demo_admin" {
  name = "cerberus-demo-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
