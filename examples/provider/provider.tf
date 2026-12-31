terraform {
  required_providers {
    prismabrowser = {
      source  = "PaloAltoNetworks/prismabrowser"
      version = ">= 0.1.0"
    }
  }
}

provider "prismabrowser" {
  client_id     = var.client_id
  client_secret = var.client_secret
  tsg_id        = var.tsg_id
}
