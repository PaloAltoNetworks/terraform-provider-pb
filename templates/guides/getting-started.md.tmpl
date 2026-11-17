---
page_title: "Getting started: bring an existing tenant under Terraform"
subcategory: ""
description: |-
  Export a tenant's current policy as Terraform import blocks, generate the matching configuration, and import it into Terraform state.
---

# Getting started: bring an existing tenant under Terraform

Most tenants already have a policy configured in the Prisma Browser console. Rather than writing
that configuration by hand, you can export it from the API as Terraform `import` blocks, let
Terraform generate the matching `resource` blocks, and then import everything into state. After
that, Terraform manages the policy and every change goes through `terraform plan` and `terraform apply`.

The export covers:

- policy rules: `pb_sign_in_rule`, `pb_security_rule`, `pb_access_and_data_rule`, `pb_customization_rule`
- policy sections: `pb_sign_in_section`, `pb_security_section`, `pb_access_and_data_section`, `pb_customization_section`
- rule and section order: one `pb_policy_positions` per policy type

## Prerequisites

- Terraform 1.5 or later (1.14 or later to publish the draft from Terraform).
- A service account with read access to the tenant's policy: its client ID, client secret and the tenant's TSG ID.

## 1. Configure the provider

Create an empty folder with a `main.tf`:

```terraform
terraform {
  required_providers {
    pb = {
      source  = "terraform.dev-us.talon-sec.com/paloaltonetworks/pb"
      version = "0.1.0-alpha"
    }
  }
}

provider "pb" {}
```

The provider reads its credentials from environment variables, which keeps them out of the configuration:

```shell
export PB_CLIENT_ID="<client id>"
export PB_CLIENT_SECRET="<client secret>"
export PB_TSG_ID="<tsg id>"
```

Then run `terraform init`.

## 2. Export the policy as import blocks

Get an access token, then call the export endpoint and save the response as `import.tf`:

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

Terraform only writes `generated.tf` when the file does not exist yet. If the plan reports errors in the
generated configuration, fix them in `generated.tf` and run `terraform plan` again, without the flag.

Known issue in 0.1.0-alpha: access-and-data rules can fail with errors such as
`Attribute applications.saas.specific.web_classifications list must contain at least 1 elements ... got: 0`.
Delete the empty-list lines it names (`application_ids = []`, `urls = []`, `web_classifications = []`)
from `generated.tf` and run `terraform plan` again.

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
