provider "aws" {
  region  = var.aws_region
  profile = var.aws_profile
}

data "aws_caller_identity" "current" {}

# Dedicated S3 vault for the AngelOne-style demo brokerage app (KYC docs & contract notes)
resource "aws_s3_bucket" "angelone_vault_bucket" {
  bucket_prefix = "angelone-vault-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "angelone_vault_block" {
  bucket = aws_s3_bucket.angelone_vault_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket" "cloudtrail_bucket" {
  bucket_prefix = "cloudtrail-logs-anomaly-"
  force_destroy = true
}

resource "aws_s3_bucket_policy" "cloudtrail_bucket_policy" {
  bucket = aws_s3_bucket.cloudtrail_bucket.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.cloudtrail_bucket.arn
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.cloudtrail_bucket.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      }
    ]
  })
}

resource "aws_cloudtrail" "main_trail" {
  name                          = "activity-anomaly-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail_bucket.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true

  # Enable S3 Data Events scoped strictly to the AngelOne demo app vault bucket
  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.angelone_vault_bucket.arn}/"]
    }
  }

  depends_on = [aws_s3_bucket_policy.cloudtrail_bucket_policy]
}

resource "aws_iam_user" "ml_service_user" {
  name = "ml-service-reader"
}

resource "aws_iam_access_key" "ml_service_key" {
  user = aws_iam_user.ml_service_user.name
}

resource "aws_iam_user_policy" "ml_service_policy" {
  name = "ml-service-s3-read"
  user = aws_iam_user.ml_service_user.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.cloudtrail_bucket.arn,
          "${aws_s3_bucket.cloudtrail_bucket.arn}/*"
        ]
      }
    ]
  })
}

# Dedicated least-privilege IAM user for the AngelOne demo app's S3 vault
resource "aws_iam_user" "angelone_app_user" {
  name = "angelone-demo-app"
}

resource "aws_iam_access_key" "angelone_app_key" {
  user = aws_iam_user.angelone_app_user.name
}

resource "aws_iam_user_policy" "angelone_app_policy" {
  name = "angelone-vault-rw"
  user = aws_iam_user.angelone_app_user.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.angelone_vault_bucket.arn,
          "${aws_s3_bucket.angelone_vault_bucket.arn}/*"
        ]
      }
    ]
  })
}
