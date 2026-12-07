# Prisma Browser Terraform provider: full documentation for AI agents

This file holds every guide and resource page of the Prisma Browser Terraform provider
(`PaloAltoNetworks/pb`), generated from the docs in the repository. Read the rules below
before you plan or apply anything for a user.

## Rules for agents

1. Every resource writes to the tenant's draft configuration. Nothing reaches users until the draft is published.
2. Never run `terraform apply -invoke=action.pb_publish_draft.<name>` without the user's explicit approval in the same conversation. Publishing is tenant-wide and includes changes made outside Terraform.
3. Always run `terraform plan` and show the user every `destroy` line before `terraform apply`.
4. `pb_policy_positions` deletes every rule and section of its policy type that it does not list. Never write it from scratch: import it from the tenant's export.
5. A section's `items` is the complete list of its rules. A rule not listed there is deleted.
6. Create new rules with `mode = "disabled"`. Enable them only after the user confirms their place in the policy.
7. To adopt existing configuration, use the export, then `terraform plan -generate-config-out=generated.tf`. The plan after generating must show only imports.
8. Never print or commit `PB_CLIENT_SECRET`. Read credentials from `PB_CLIENT_ID`, `PB_CLIENT_SECRET` and `PB_TSG_ID`.
9. Ask the user which level they want Terraform to own (objects only, individual rules, one section, or a whole policy type) before you write configuration. See the "Choose what Terraform manages" guide.
