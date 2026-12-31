---
page_title: "Choose what Terraform manages"
subcategory: "Manage policy"
description: |-
  Four levels of ownership, from objects only to a whole policy type: what Terraform owns at each level, what it deletes, and a runnable starter for each.
---

# Choose what Terraform manages

**Goal:** decide how much of the tenant Terraform owns, so Terraform and Strata Cloud Manager never change the same object.

You do not have to manage everything. Pick the smallest level that covers your use case, and move up later.

| Level | Terraform manages | Strata Cloud Manager keeps | Terraform deletes | Starter |
|---|---|---|---|---|
| 1. Objects only | User groups, device groups, custom applications | All policy | Nothing outside its state | `objects-only` |
| 2. Individual rules | The rules you declare | Sections and order | Nothing outside its state | None |
| 3. One section | One section and every rule in it | Every other section, rule and the top-level order | Rules added to that section outside Terraform | `one-section` |
| 4. Whole policy type | Every rule, section and position of one policy type | The other policy types | Any rule or section of that policy type it does not list | `whole-policy-type` |

The starters are in [`examples/starters`](https://github.com/PaloAltoNetworks/terraform-provider-prismabrowser/tree/main/examples/starters). Copy a folder, export your credentials, and run it.

## Level 1: Objects only

Manage the objects rules refer to, and leave the rules in Strata Cloud Manager. This is the safest start: no policy changes.

```terraform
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
```

## Level 2: Individual rules

Declare `pb_<type>_rule` resources without a section or positions. Terraform owns their content, and administrators keep
the order in Strata Cloud Manager.

~> A new rule is created at the **top** of its policy type, where it is evaluated first. Create it with `mode = "disabled"`, move it in Strata Cloud Manager, then enable it.

## Level 3: One section

Terraform owns one section and the order of the rules inside it. Strata Cloud Manager keeps everything else, including where the section sits in the policy.

```terraform
# One section: Terraform manages one access and data section and the two rules
# inside it. Every other rule and section in the policy stays with the console.
# Both rules are disabled, so applying this affects nobody.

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

locals {
  no_other_apps = {
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }
}

resource "prismabrowser_access_and_data_rule" "allow_wiki" {
  name = "terraform-allow-wiki"
  mode = "disabled"

  applications = merge(local.no_other_apps, {
    saas = { access_mode = "specific", specific = { urls = ["*://wiki.example.com/*"] } }
  })

  access   = { action = "allow" }
  tracking = { log_level = "on" }
}

resource "prismabrowser_access_and_data_rule" "block_file_sharing" {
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
resource "prismabrowser_access_and_data_section" "terraform_managed" {
  name = "Managed by Terraform"

  items = [
    { id = prismabrowser_access_and_data_rule.allow_wiki.id, name = prismabrowser_access_and_data_rule.allow_wiki.name },
    { id = prismabrowser_access_and_data_rule.block_file_sharing.id, name = prismabrowser_access_and_data_rule.block_file_sharing.name },
  ]
}
```

!> Agree with your team that this section belongs to Terraform. A rule someone adds to it in Strata Cloud Manager is deleted by the next `terraform apply`.

To take over a section that already exists, see [Import existing configuration](import-existing-configuration.md#one-section).

## Level 4: Whole policy type

Terraform owns the full top level of one policy type through `prismabrowser_policy_positions`, plus every section and rule in it.
Changes to that policy type go through Terraform only.

!> `prismabrowser_policy_positions` deletes every rule and section of its policy type that it does not list. Never start from an empty file. Start from an export of the tenant's current policy, and read every `destroy` line of the plan.

The `whole-policy-type` starter includes `export.sh`, which writes the import blocks for one policy type. It needs an access token in `TOKEN` (see [Access tokens](https://pan.dev/sase/docs/access-tokens/)):

```shell
export TOKEN=<access token>
./export.sh sign-in > import.tf
terraform init
terraform plan -generate-config-out=generated.tf
terraform plan
```

The last plan must show only imports. Then continue with step 4 of [Import existing configuration](import-existing-configuration.md#4-review-the-plan).

Declare one `prismabrowser_policy_positions` per policy type, in one Terraform configuration. Two resources for the same policy type delete each other's rules on every apply.

## Move up a level

- From level 2 to 3: add a section resource that lists your rules. The rules move into it on apply.
- From level 3 to 4: import the policy type's other rules and sections and its `prismabrowser_policy_positions`, as in [Import existing configuration](import-existing-configuration.md).

## Next steps

- [Import existing configuration](import-existing-configuration.md): bring existing objects under Terraform at any level.
- [Best practices](best-practices.md): ownership rules for teams.
