# Installation

!!! warning "Early alpha"
    These are early builds, served from a temporary registry until the provider is published to the Terraform Registry.
    Expect breaking changes between versions. When the official release ships, `source` changes to `PaloAltoNetworks/pb`.

`>= 0.1.0` installs the newest published build:

```terraform
terraform {
  required_providers {
    pb = {
      source  = "terraform.dev-us.talon-sec.com/paloaltonetworks/pb"
      version = ">= 0.1.0"
    }
  }
}

provider "pb" {
  client_id     = var.client_id
  client_secret = var.client_secret
  tsg_id        = var.tsg_id
}
```

Then run `terraform init`. To pick up a newer build, run `terraform init -upgrade`.

The published versions are listed at
[/v1/providers/paloaltonetworks/pb/versions](https://terraform.dev-us.talon-sec.com/v1/providers/paloaltonetworks/pb/versions).
