---
page_title: "Import existing configuration"
subcategory: "Manage policy"
description: |-
  Bring objects created in Strata Cloud Manager under Terraform: one object, one section, one resource type, one policy type, or the whole tenant, using the export endpoint and generated configuration.
---

# Import existing configuration

**Goal:** have Terraform adopt objects that already exist on the tenant, without changing them.

The flow is the same at every scope:

1. **Export:** get Terraform `import` blocks for the objects you want.
2. **Trim:** delete the blocks you do not want Terraform to own.
3. **Generate:** `terraform plan -generate-config-out=generated.tf` writes the matching `resource` blocks.
4. **Review:** the plan must show only imports.
5. **Import:** `terraform apply` records the objects in state. Nothing changes on the tenant.

The export covers:

- policy rules: `prismabrowser_sign_in_rule`, `prismabrowser_security_rule`, `prismabrowser_access_and_data_rule`, `prismabrowser_customization_rule`
- policy sections: `prismabrowser_sign_in_section`, `prismabrowser_security_section`, `prismabrowser_access_and_data_section`, `prismabrowser_customization_section`
- rule and section order: one `prismabrowser_policy_positions` per policy type
- local user groups: `prismabrowser_user_group`
- device groups: `prismabrowser_device_group`
- custom applications: `prismabrowser_custom_application`

## Before you begin

- A folder with the provider configured, as in [step 1 of Getting started](getting-started.md#1-configure-the-provider).
- The credentials exported as `PB_CLIENT_ID`, `PB_CLIENT_SECRET` and `PB_TSG_ID`.
- An access token for the service account. See [Access tokens](https://pan.dev/sase/docs/access-tokens/) on pan.dev.
- `curl`.
- Terraform 1.5 or later.

## 1. Export import blocks

These calls go to the Prisma Browser API directly. For authentication and the full API reference, see the [Prisma Browser developer docs](https://pan.dev/prisma-browser/) on pan.dev.

Get an access token as described in [Access tokens](https://pan.dev/sase/docs/access-tokens/), then export it:

```shell
export TOKEN=<access token>
```

Then pick your scope:

| Scope | Do this |
|---|---|
| Whole tenant | Call the export with no `resourceType`. |
| One resource type | Add `resourceType`, for example `resourceType=prismabrowser_user_group`. |
| One policy type | Run `export.sh` from the [`whole-policy-type` starter](https://github.com/PaloAltoNetworks/terraform-provider-prismabrowser/tree/main/examples/starters/whole-policy-type). |
| One section | See [One section](#one-section). |
| One object | Write the block yourself. See [One object](#one-object). |

```shell
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "https://api.sase.paloaltonetworks.com/seb-api/v1/configuration-management/export-to-terraform?includeBaselineRules=false" \
  -o import.tf
```

The endpoint always exports the `draft` configuration, which is what Terraform writes to.

| Parameter | Values | Default |
|---|---|---|
| `resourceType` | `pb_<type>_rule`, `pb_<type>_section`, `prismabrowser_policy_positions`, `prismabrowser_user_group`, `prismabrowser_device_group`, `prismabrowser_custom_application` | All |
| `includeBaselineRules` | Set to `false`. The provider handles baseline rules. | `true` |

`import.tf` holds one block per object, with the object's name as a comment:

```terraform
# Engineering sign-in rules
import {
  to = prismabrowser_sign_in_section.engineering_sign_in_rules
  id = "0SR01M757FTH0XDXVS9BT1MFH05H4"
}
```

-> If `import.tf` is empty, the export failed; check the `curl` error output on stderr (or re-run without `-f` to see the response body). If the full export fails with `RESPONSE_TOO_LARGE` (over 10 MB), export one `resourceType` at a time and concatenate the files.

### One section

The export has no section filter. Take over one section in two passes:

1. Export with `resourceType=pb_<type>_section`, keep only the block whose comment is your section's name, and run steps 2 to 5.
2. The generated section lists its rules in `items`. Write one `import` block per rule ID, then run steps 2 to 5 again.

Leave out `prismabrowser_policy_positions`. The section keeps the place it has in Strata Cloud Manager.

### One object

```terraform
import {
  to = prismabrowser_sign_in_rule.allow_engineers
  id = "0RL01M7P6YGH40PDWF5AEZD36S82C"
}
```

`to` is the address you choose. `id` is the object's ID from the export or the API.

## 2. Trim

Delete every block for an object Terraform should not own. Keep `prismabrowser_policy_positions` only if you manage a whole policy type, as in
[Choose what Terraform manages](choose-what-terraform-manages.md#level-4-whole-policy-type).

## 3. Generate the configuration

```shell
terraform plan -generate-config-out=generated.tf
```

Terraform reads each object and writes a `resource` block for it:

```terraform
# __generated__ by Terraform from "0SR01M757FTH0XDXVS9BT1MFH05H4"
resource "prismabrowser_sign_in_section" "engineering_sign_in_rules" {
  items = [
    {
      id   = "0RL01M7NSMN6681A2W3EV4GTZZQ64"
      name = "Allow engineers"
    },
  ]
  name = "Engineering sign-in rules"
}
```

- Attributes written as `null` are unset. You can delete those lines.
- Terraform writes `generated.tf` only if it does not exist. To regenerate, delete it first.
- If the plan reports an error in `generated.tf`, fix the file and run `terraform plan` without the flag.

## 4. Review the plan

```shell
terraform plan
```

Expect only imports:

```
Plan: 16 to import, 0 to add, 0 to change, 0 to destroy.
```

!> If the plan shows any change or destroy, applying it changes the tenant. Fix `generated.tf` until the plan shows imports only.

## 5. Import

```shell
terraform apply
```

**Verify:** `terraform plan` reports `No changes.`

Then tidy up:

- Delete `import.tf`. Import blocks are needed once.
- Move the resources out of `generated.tf` into files you organize.
- In `items` of sections and positions, replace literal IDs with references, for example `id = prismabrowser_sign_in_rule.allow_engineers.id` and `name = prismabrowser_sign_in_rule.allow_engineers.name`. Terraform then creates and deletes rules in the right order.

## Next steps

- [Publish and CI/CD](publish-and-ci-cd.md): run Terraform from a pipeline from now on.
- [Best practices](best-practices.md): adopt one resource type at a time.
