# Objects only: Terraform manages a user group, a device group and a custom
# application. No policy is touched, and nothing here needs publishing to exist,
# but rules only use these objects after the draft is published.

terraform {
  required_providers {
    prismabrowser = {
      source  = "PaloAltoNetworks/prismabrowser"
      version = ">= 0.1.0"
    }
  }
}

# Credentials come from PB_CLIENT_ID, PB_CLIENT_SECRET and PB_TSG_ID.
provider "prismabrowser" {}

resource "prismabrowser_user_group" "contractors" {
  name = "contractors"
}

resource "prismabrowser_device_group" "managed_laptops" {
  name     = "managed-laptops"
  platform = "Desktop Browser"

  attributes = {
    screen_lock     = { enabled = true }
    disk_encryption = { enabled = true, any_vendor = true }
  }
}

resource "prismabrowser_custom_application" "wiki" {
  name           = "internal-wiki"
  classification = "Sanctioned"
  urls           = ["*://wiki.example.com/*"]
}
