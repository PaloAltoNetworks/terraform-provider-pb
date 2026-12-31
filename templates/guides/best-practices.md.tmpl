---
page_title: "Best practices"
subcategory: "Manage policy"
description: |-
  Rules for running the Prisma Browser provider in a team: one owner per object, safe adoption, and changes that never surprise users.
---

# Best practices

## Ownership

**Do**

- Give every object exactly one owner: Terraform or Strata Cloud Manager.
- Tell administrators which sections and policy types Terraform owns. Name Terraform sections clearly, for example `Managed by Terraform`.

**Don't**

- Import the same object into two Terraform configurations.
- Edit a Terraform-owned section in Strata Cloud Manager. The next apply reverts the edit, or deletes the rule.
- Use `lifecycle { ignore_changes = all }` to hide drift. Decide who owns the object instead.

## Adoption

**Do**

- Start at the smallest level in [Choose what Terraform manages](choose-what-terraform-manages.md).
- Adopt one resource type or one section per change, and confirm `terraform plan` shows `No changes` before the next.
- Rewrite generated configuration before you treat it as the source: use references in `items`, and readable resource names.

**Don't**

- Write `prismabrowser_policy_positions` by hand. Import it, as in [Import existing configuration](import-existing-configuration.md).
- Apply a plan that shows a `destroy` you did not expect.

## Changes

**Do**

- Create rules with `mode = "disabled"`, place them, then enable them in a second change.
- Use `for_each` keyed by a stable name for repeated rules, never `count`. Removing an item from a `count` list shifts every rule after it.
- Publish as a separate, approved step. See [Publish and CI/CD](publish-and-ci-cd.md).
- Run one Terraform run per tenant at a time.

**Don't**

- Use `terraform state rm` to stop managing an object. Use a `removed` block, which leaves the object on the tenant:

```terraform
removed {
  from = prismabrowser_sign_in_rule.legacy
  lifecycle {
    destroy = false
  }
}
```

## Credentials

**Do**

- Add a `.gitignore` with `*.tfvars`, `*.tfstate`, `*.tfstate.*` and `.terraform/` before the first commit. See [Getting started](getting-started.md).
- In CI, pass credentials as `PB_CLIENT_ID`, `PB_CLIENT_SECRET` and `PB_TSG_ID` from the pipeline's secret store.

**Don't**

- Commit `terraform.tfvars` or a client secret in any `.tf` file.
