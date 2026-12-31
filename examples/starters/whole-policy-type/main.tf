# Whole policy type: Terraform manages every rule, section and position of one
# policy type. Start from the tenant's current policy, never from an empty file:
# prismabrowser_policy_positions deletes every rule and section it does not list.
#
#   1. export TOKEN=<access token>   (see https://pan.dev/sase/docs/access-tokens/)
#      ./export.sh sign-in > import.tf
#   2. terraform init
#   3. terraform plan -generate-config-out=generated.tf
#   4. terraform plan    (must show only imports)
#   5. terraform apply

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
