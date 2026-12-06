---
page_title: "Import a single object"
subcategory: ""
description: |-
  Bring one object that was created outside Terraform under Terraform, using an import block and generated configuration.
---

# Import a single object

Not everything starts in Terraform. When an object already exists on the tenant, you can have Terraform
adopt it: you point an `import` block at the object, Terraform writes the matching configuration for you,
and from then on Terraform manages it. This guide does it for one sign-in rule, so you learn the steps
before importing a whole tenant in [Import your existing configuration](import-your-existing-configuration.md).

## Prerequisites

A folder with the provider configured as in [step 1 of Getting started, part 1](getting-started-part-1.md#1-configure-the-provider)
and `terraform init` already run. Step 1 calls the API directly, so also export `PB_CLIENT_ID`, `PB_CLIENT_SECRET` and
`PB_TSG_ID` in your shell, with the same values as in `terraform.tfvars`.

## 1. Create a rule outside Terraform

Create the rule through the API, as someone who does not use Terraform would. The rule is disabled,
so it affects nobody:

```shell
TOKEN=$(curl -s -u "$PB_CLIENT_ID:$PB_CLIENT_SECRET" \
  -d grant_type=client_credentials -d scope="tsg_id:$PB_TSG_ID" \
  https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token | jq -r .access_token)

curl -s -f -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "example-getting-started", "mode": "disabled", "action": "allow", "scope": {"users": {"isAny": true}}}' \
  https://api.sase.paloaltonetworks.com/seb-api/v1/policy/sign-in/rules
```

The response carries the rule's ID:

```json
{"id": "0RL01M7P6YGH40PDWF5AEZD36S82C"}
```

Keep it. You can create the rule in the Prisma Browser console instead; the sign-in policy
the API returns from `GET /v1/policy/sign-in` lists every rule with its ID and name.

## 2. Write an import block

Create `import.tf`:

```terraform
import {
  to = pb_sign_in_rule.example_getting_started
  id = "0RL01M7P6YGH40PDWF5AEZD36S82C"
}
```

`to` is the address the rule will have in your configuration: a resource type and a name you choose.
`id` is the ID from step 1.

## 3. Generate the configuration

```shell
terraform plan -generate-config-out=generated.tf
```

Terraform reads the rule through the provider and writes the matching `resource` block into `generated.tf`:

```terraform
# __generated__ by Terraform from "0RL01M7P6YGH40PDWF5AEZD36S82C"
resource "pb_sign_in_rule" "example_getting_started" {
  action      = "allow"
  description = null
  mode        = "disabled"
  name        = "example-getting-started"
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
```

Attributes that are not set on the rule are written as `null`. You can remove those lines; it makes no difference to the plan.

Terraform only writes `generated.tf` when the file does not exist yet. If the plan reports errors in the
generated configuration, fix them in `generated.tf` and run `terraform plan` again, without the flag.

## 4. Check the plan

```shell
terraform plan
```

The plan must show an import and nothing else:

```
Plan: 1 to import, 0 to add, 0 to change, 0 to destroy.
```

If it shows a change, the configuration does not match the rule, and applying would change the rule.
Fix the configuration until the plan shows the import only.

## 5. Import it

```shell
terraform apply
```

The apply records the rule in Terraform state. It does not change anything on the tenant.
Afterwards `terraform plan` reports `No changes`.

Delete `import.tf`, since an import block is only needed once. Move the resource out of `generated.tf` into
a file of your choosing, and the rule is now an ordinary Terraform-managed rule: change `description`,
run `terraform apply`, and the rule on the tenant changes with it.

## Next steps

[Import your existing configuration](import-your-existing-configuration.md) does the same for every rule,
section and position of a tenant, using an export of the tenant's policy to write all the import blocks at once.
