# Objects only: Terraform manages a user group, a device group and a custom
# application. No policy is touched, and nothing here needs publishing to exist,
# but rules only use these objects after the draft is published.

terraform {
  required_providers {
    pb = {
      source  = "terraform.dev-us.talon-sec.com/paloaltonetworks/pb"
      version = "0.1.0-alpha.1"
    }
  }
}

# Credentials come from PB_CLIENT_ID, PB_CLIENT_SECRET and PB_TSG_ID.
provider "pb" {}

resource "pb_user_group" "contractors" {
  name = "contractors"
}

resource "pb_device_group" "managed_laptops" {
  name     = "managed-laptops"
  platform = "Desktop Browser"

  attributes = {
    screen_lock     = { enabled = true }
    disk_encryption = { enabled = true, any_vendor = true }
  }
}

resource "pb_custom_application" "wiki" {
  name           = "internal-wiki"
  classification = "Sanctioned"
  urls           = ["*://wiki.example.com/*"]
}
