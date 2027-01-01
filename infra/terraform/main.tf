terraform {
  required_version = ">= 1.6.0"
}

variable "environment" {
  type    = string
  default = "staging"
}

variable "service_name" {
  type    = string
  default = "agentic-grc-platform"
}

output "deployment_summary" {
  value = {
    service     = var.service_name
    environment = var.environment
    components  = ["api", "postgres", "opa", "outbox_worker"]
  }
}
