variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "pkion"
}

variable "instance_type" {
  description = "EC2 instance type."
  type        = string
  default     = "t3.micro"
}

variable "root_volume_size" {
  description = "Root EBS volume size in GiB."
  type        = number
  default     = 20
}

variable "allowed_cidr" {
  description = "CIDR allowed to reach SSH and the API. Use your own IP, e.g. 203.0.113.10/32."
  type        = string

  validation {
    condition     = can(cidrhost(var.allowed_cidr, 0))
    error_message = "allowed_cidr must be a valid CIDR block."
  }
}

variable "ssh_public_key" {
  description = "SSH public key registered for the ubuntu user."
  type        = string
}

variable "app_repo_url" {
  description = "Optional HTTPS Git URL of this repository; when set, cloud-init builds and runs the API."
  type        = string
  default     = ""

  validation {
    condition     = var.app_repo_url == "" || can(regex("^https://", var.app_repo_url))
    error_message = "app_repo_url must be empty or an https:// Git URL."
  }
}

variable "api_port" {
  description = "Host port exposed for the API."
  type        = number
  default     = 8000
}

variable "pkion_api_token" {
  description = "Bearer token required by the API (at least 16 safe characters)."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[A-Za-z0-9._~-]{16,}$", var.pkion_api_token))
    error_message = "pkion_api_token must be at least 16 characters from [A-Za-z0-9._~-]."
  }
}
