terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

# Fake-Zugangsdaten: Wir erzeugen nur einen Plan, es wird nichts angelegt
provider "aws" {
  region                      = "eu-central-1"
  access_key                  = "mock"
  secret_key                  = "mock"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

resource "aws_db_instance" "customers" {
  identifier          = "customers-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin"
  password            = "change-me-123"
  skip_final_snapshot = true
}

resource "aws_ebs_volume" "data" {
  availability_zone = "eu-central-1a"
  size              = 10
  encrypted         = false
}

resource "aws_s3_bucket" "logs" {
  bucket = "c5scan-demo-logs"
}