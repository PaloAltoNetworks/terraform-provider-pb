# One section: Terraform manages one access and data section and the two rules
# inside it. Every other rule and section in the policy stays with the console.
# Both rules are disabled, so applying this affects nobody.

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

locals {
  no_other_apps = {
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }
}

resource "pb_access_and_data_rule" "allow_wiki" {
  name = "terraform-allow-wiki"
  mode = "disabled"

  applications = merge(local.no_other_apps, {
    saas = { access_mode = "specific", specific = { urls = ["*://wiki.example.com/*"] } }
  })

  access   = { action = "allow" }
  tracking = { log_level = "on" }
}

resource "pb_access_and_data_rule" "block_file_sharing" {
  name = "terraform-block-file-sharing"
  mode = "disabled"

  applications = merge(local.no_other_apps, {
    saas = { access_mode = "specific", specific = { urls = ["*://files.example.com/*"] } }
  })

  access   = { action = "block" }
  tracking = { log_level = "on" }
}

# items is the complete, ordered list of rules in the section. A rule added to
# this section in the console is deleted by the next apply.
resource "pb_access_and_data_section" "terraform_managed" {
  name = "Managed by Terraform"

  items = [
    { id = pb_access_and_data_rule.allow_wiki.id, name = pb_access_and_data_rule.allow_wiki.name },
    { id = pb_access_and_data_rule.block_file_sharing.id, name = pb_access_and_data_rule.block_file_sharing.name },
  ]
}
