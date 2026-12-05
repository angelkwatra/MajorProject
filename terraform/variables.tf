variable "aws_region" {
  description = "AWS Region to deploy to"
  type        = string
  default     = "ap-south-1"
}

variable "aws_profile" {
  description = "AWS CLI profile for CloudSentinel deployment"
  type        = string
  default     = "cloud-sentinel-new"
}
