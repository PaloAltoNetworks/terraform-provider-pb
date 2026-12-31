terraform {
  required_providers {
    pb = {
      source  = "PaloAltoNetworks/prisma-browser"
      version = ">= 0.1.0"
    }
  }
}

provider "pb" {
  client_id     = var.client_id
  client_secret = var.client_secret
  tsg_id        = var.tsg_id
}
