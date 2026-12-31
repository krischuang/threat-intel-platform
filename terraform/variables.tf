variable "region" {
  type    = string
  default = "ap-southeast-2"
}

variable "environment_name" {
  type    = string
  default = "dev"
}

variable "container_image" {
  description = "Container image for the App Runner service, e.g. an ECR tag."
  type        = string
  default     = "public.ecr.aws/example/threat-intel-platform:latest"
}
