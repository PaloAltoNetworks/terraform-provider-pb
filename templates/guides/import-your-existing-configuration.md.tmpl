---
page_title: "Import your existing configuration"
subcategory: ""
description: |-
  Export a tenant's current policy as Terraform import blocks, generate the matching configuration, and import it into Terraform state.
---

# Import your existing configuration

Most tenants already have a policy configured in the Prisma Browser console. Rather than writing
that configuration by hand, you can export it from the API as Terraform `import` blocks, let
Terraform generate the matching `resource` blocks, and then import everything into state. After
that, Terraform manages the policy and every change goes through `terraform plan` and `terraform apply`.

The export covers:

- policy rules: `pb_sign_in_rule`, `pb_security_rule`, `pb_access_and_data_rule`, `pb_customization_rule`
- policy sections: `pb_sign_in_section`, `pb_security_section`, `pb_access_and_data_section`, `pb_customization_section`
- rule and section order: one `pb_policy_positions` per policy type

New to the provider? Start with [Getting started, part 1](getting-started-part-1.md), and try
[Import a single object](import-a-single-object.md) first: it walks through the same steps for one rule.

## Prerequisites

- Terraform 1.5.
- A service account with read access to the tenant's policy: its client ID, client secret and the tenant's TSG ID.

## 1. Configure the provider

Create an empty folder with a `main.tf`:

```terraform
terraform {
  required_providers {
    pb = {
      source  = "terraform.dev-us.talon-sec.com/paloaltonetworks/pb"
      version = "0.1.0-alpha.1"
    }
  }
}

provider "pb" {
  client_id     = var.client_id
  client_secret = var.client_secret
  tsg_id        = var.tsg_id
}
```

Declare the three variables in a `variables.tf`:

```terraform
variable "client_id" {
  type = string
}

variable "client_secret" {
  type      = string
  sensitive = true
}

variable "tsg_id" {
  type = string
}
```

Set their values in a `terraform.tfvars`, which Terraform reads automatically:

```terraform
client_id     = "<client id>"
client_secret = "<client secret>"
tsg_id        = "<tsg id>"
```

Then run `terraform init`.

## 2. Export the policy as import blocks

Get an access token, then call the export endpoint and save the response as `import.tf`.
These calls go to the API directly, so first export the same three values from `terraform.tfvars` in your shell:

```shell
export PB_CLIENT_ID="<client id>"
export PB_CLIENT_SECRET="<client secret>"
export PB_TSG_ID="<tsg id>"
```

Note: the export endpoint is not in the public Prisma Browser API reference yet. It was added
for this provider, and its path and output may change before the provider's first stable release.

```shell
TOKEN=$(curl -s -u "$PB_CLIENT_ID:$PB_CLIENT_SECRET" \
  -d grant_type=client_credentials -d scope="tsg_id:$PB_TSG_ID" \
  https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token | jq -r .access_token)

curl -s -f -H "Authorization: Bearer $TOKEN" \
  "https://api.sase.paloaltonetworks.com/seb-api/v1/policy/export?includeBaselineRules=false" \
  -o import.tf
```

Always pass `includeBaselineRules=false`. Every policy type has a baseline rule: the tenant's built-in
default rule that sits at the bottom of the policy and cannot be deleted or moved. It should stay out of
Terraform, and leaving it out of the export keeps it out of the generated configuration.

`import.tf` holds one block per object, addressing a provider resource by the object's ID:

```terraform
# Engineering sign-in rules
import {
  to = pb_sign_in_section.engineering_sign_in_rules
  id = "0SR01M757FTH0XDXVS9BT1MFH05H4"
}

# sign-in positions
import {
  to = pb_policy_positions.sign_in_positions
  id = "sign-in"
}
```

Other query parameters:

- `configurationVersion`: `draft` (the default) or `active`. The draft is the configuration Terraform
  writes to, so export it unless you have a reason not to.
- `resourceType`: export a single resource type, for example `resourceType=pb_security_rule`. Use this when
  the full export fails with `RESPONSE_TOO_LARGE` (over 10 MB), and concatenate the files.

## 3. Generate the configuration

```shell
terraform plan -generate-config-out=generated.tf
```

For every import block, Terraform reads the object through the provider and writes a matching
`resource` block into `generated.tf`. Attributes that are not set on the object are written as `null`.
You can remove those lines; it makes no difference to the plan.

For a sign-in policy with a rule `Block contractors` at the top, then a section
`Engineering sign-in rules` holding the rule `Allow engineers`, `generated.tf` looks like this
(the `Allow engineers` rule block is left out; it has the same shape as the first one):

```terraform
# __generated__ by Terraform
# Please review these resources and move them into your main configuration files.

# __generated__ by Terraform from "0RL01M7P6YGH40PDWF5AEZD36S82C"
resource "pb_sign_in_rule" "block_contractors" {
  action      = "block"
  description = null
  mode        = "active"
  name        = "Block contractors"
  scope = {
    device_groups = {
      device_groups = []
      is_any        = true
    }
    locations = {
      is_any    = true
      locations = []
    }
    private_ips = {
      is_any      = true
      private_ips = []
    }
    public_ips = {
      is_any     = true
      public_ips = []
    }
    users = {
      is_any      = true
      user_groups = []
      users       = []
    }
  }
}

# __generated__ by Terraform from "0SR01M757FTH0XDXVS9BT1MFH05H4"
resource "pb_sign_in_section" "engineering_sign_in_rules" {
  items = [
    {
      id   = "0RL01M7NSMN6681A2W3EV4GTZZQ64"
      name = "Allow engineers"
    },
  ]
  name = "Engineering sign-in rules"
}

# __generated__ by Terraform from "sign-in"
resource "pb_policy_positions" "sign_in_positions" {
  items = [
    {
      id   = "0RL01M7P6YGH40PDWF5AEZD36S82C"
      name = "Block contractors"
      type = "rule"
    },
    {
      id   = "0SR01M757FTH0XDXVS9BT1MFH05H4"
      name = "Engineering sign-in rules"
      type = "section"
    },
  ]
  policy_type = "sign-in"
}
```

The generated `items` hold literal ids. Replacing them with references, for example
`id = pb_sign_in_rule.block_contractors.id` and `name = pb_sign_in_rule.block_contractors.name`,
lets Terraform create and delete rules before it applies the order, and keeps each `name` in step
with the rule it labels.

Terraform only writes `generated.tf` when the file does not exist yet. If the plan reports errors in the
generated configuration, fix them in `generated.tf` and run `terraform plan` again, without the flag.

## 4. Review the plan

```shell
terraform plan
```

The plan must show only imports:

```
Plan: 16 to import, 0 to add, 0 to change, 0 to destroy.
```

If it shows changes, `generated.tf` does not match the tenant, and applying would change the tenant.
Fix the configuration until the plan shows imports only.

## 5. Import into state

```shell
terraform apply
```

The apply records every object in Terraform state. It does not change anything on the tenant.
Afterwards `terraform plan` reports `No changes`, and you can:

- delete `import.tf`; import blocks are only needed once
- move the resources out of `generated.tf` into files organized the way you like

## Next steps

Every change Terraform makes goes to the tenant's draft configuration, and nothing reaches users
until the draft is published. Publish from Terraform with the `pb_publish_draft` action, or from the console.
