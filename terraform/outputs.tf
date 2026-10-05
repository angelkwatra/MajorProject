output "cloudtrail_bucket_name" {
  description = "S3 bucket storing CloudTrail logs"
  value       = aws_s3_bucket.cloudtrail_bucket.id
}

output "ml_service_access_key" {
  description = "Access key for the ML service"
  value       = aws_iam_access_key.ml_service_key.id
}

output "ml_service_secret_key" {
  description = "Secret key for the ML service"
  value       = aws_iam_access_key.ml_service_key.secret
  sensitive   = true
}
