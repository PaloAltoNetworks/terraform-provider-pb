---
page_title: "Troubleshooting"
subcategory: "Manage policy"
description: |-
  Common plan, apply, import and publish problems with the Prisma Browser provider, their cause and the fix.
---

# Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| The plan deletes rules or sections you never declared. | `prismabrowser_policy_positions` or a section lists the complete set, and those items are missing from `items`. | Import the missing objects and add them to `items`, or confirm they should go. See [How the provider works](how-the-provider-works.md#what-terraform-owns). |
| A rule added in Strata Cloud Manager disappears after apply. | It was added to a section that Terraform owns. | Add the rule to Terraform, or move the section back to Strata Cloud Manager with a `removed` block. |
| A change made in Strata Cloud Manager is reverted. | Terraform owns the object, and the next apply restores the configuration. | Make the change in Terraform. |
| Applied changes do not reach users. | Terraform writes to the draft. | Publish the draft. See [Publish and CI/CD](publish-and-ci-cd.md). |
| `prismabrowser_policy_positions` cannot be created. | Every policy type always exists. | Import it with an `import` block whose `id` is the policy type, for example `sign-in`. |
| A URL is rejected at plan time. | It is not in the form the server stores. | Use a `*`, `http` or `https` scheme, lowercase, no `www.`, no query string or fragment. |
| `generated.tf` does not change. | Terraform writes it only if the file does not exist. | Delete `generated.tf` and run the plan with `-generate-config-out` again. |
| The plan after import shows changes. | The generated configuration does not match the object. | Edit `generated.tf` until the plan shows only imports. |
| The export fails with `RESPONSE_TOO_LARGE`. | The tenant's export is over 10 MB. | Export one `resourceType` at a time and concatenate the files. |
| `-invoke` is an unknown flag. | Actions need Terraform 1.14 or later. | Upgrade Terraform, or publish from Strata Cloud Manager. |
| Authentication fails. | A missing or wrong `PB_CLIENT_ID`, `PB_CLIENT_SECRET` or `PB_TSG_ID`. | Check the values belong to the same service account and tenant. |
