terraform {
  required_providers {
    pb = {
      source = "PaloAltoNetworks/pb"
      # When using dev_overrides in .terraformrc, version is ignored
    }
  }
}

variable "client_id" {
  type      = string
  sensitive = true
}

variable "client_secret" {
  type      = string
  sensitive = true
}

variable "tsg_id" {
  type = string
}

variable "endpoint" {
  type    = string
  default = "https://api.sase.paloaltonetworks.com/seb-api"
}

variable "auth_url" {
  type    = string
  default = "https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token"
}

provider "pb" {
  client_id     = var.client_id
  client_secret = var.client_secret
  tsg_id        = var.tsg_id
  endpoint      = var.endpoint
  auth_url      = var.auth_url
}

# User Group Example
resource "pb_user_group" "example" {
  name     = "tf-test-group"
  user_ids = ["0UR01J53935BMFGG9J1B5GC3JR0EC", "0UR01J5NAR79KZHTTRV0M200TENK3"]
}

# Security Rule Example (once implemented)
# resource "pb_security_rule" "example" {
#   name        = "tf-test-security-rule"
#   mode        = "block"
#   description = "Test rule"
#
#   scope = {
#     device_groups = {
#       device_groups = ["dg-001"]
#       is_any        = false
#     }
#   }
# }

# Sign-In Rule Example (once implemented)
# resource "pb_sign_in_rule" "example" {
#   name        = "tf-test-signin-rule"
#   mode        = "block"
#   action      = "log"
#   description = "Test sign-in rule"
# }
