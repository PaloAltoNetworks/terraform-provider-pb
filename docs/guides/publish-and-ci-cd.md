---
page_title: "Publish and CI/CD"
subcategory: "Manage policy"
description: |-
  Publish the draft configuration with the prismabrowser_publish_draft action, and run Terraform for Prisma Browser from a pipeline: plan on pull request, apply on merge, publish on approval.
---

# Publish and CI/CD

**Goal:** get Terraform changes to users safely, by hand or from a pipeline.

## Publish the draft

Every resource writes to the draft. The `prismabrowser_publish_draft` action makes the whole draft the active configuration. It needs Terraform 1.14 or later.

```terraform
action "prismabrowser_publish_draft" "this" {
  config {
    description = "Published by Terraform"
  }
}
```

An action never runs during a normal `terraform apply`. Run it by name:

```shell
terraform apply -invoke=action.prismabrowser_publish_draft.this
```

The description is recorded in the configuration history next to the published version.

!> By default, publishing is tenant-wide. Before you publish, review the draft in Strata Cloud Manager: any unpublished change there, made by anyone, goes live too.

### Publish only your own changes

Set `only_my_changes = true` to publish just the pending changes last updated by the identity the provider authenticates as, and leave other people's changes in the draft.
It is recommended to use a dedicated service-account for terraform so traces of this service-account's actions can be linked exclusively to IaC.


```terraform
action "prismabrowser_publish_draft" "mine" {
  config {
    description     = "Published by Terraform"
    only_my_changes = true
  }
}
```

The action lists the changes made by the provider's service account, then publishes exactly those. It sends each change's update time back with the publish, so it fails with a message to run it again if one of those changes was edited in between. It fails without publishing if there are more than 1000 such changes, and it warns and does nothing if there are none. A change that depends on someone else's unpublished change fails the publish, and partial publish must be enabled for the tenant.

The match is on the service account, not on the Terraform run: changes made by the same service account from another workspace are published too.

On Terraform earlier than 1.14, publish from Strata Cloud Manager.

## Pipeline pattern

| Event | Job | Reaches users |
|---|---|---|
| Pull request | `terraform plan`, posted for review | No |
| Merge to the main branch | `terraform apply` to the draft | No |
| Manual approval | `terraform apply -invoke=action.prismabrowser_publish_draft.this` | Yes |

Keep publish a separate, approved step. A merged change can then be checked in the draft before users get it.

## Example: GitHub Actions

```yaml
name: prisma-browser
on:
  pull_request:
  push:
    branches: [main]
  workflow_dispatch:
    inputs:
      publish:
        description: Publish the draft to users
        type: boolean
        default: false

concurrency: prisma-browser-tenant

env:
  PB_CLIENT_ID: ${{ secrets.PB_CLIENT_ID }}
  PB_CLIENT_SECRET: ${{ secrets.PB_CLIENT_SECRET }}
  PB_TSG_ID: ${{ secrets.PB_TSG_ID }}

jobs:
  terraform:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
      - run: terraform init
      - run: terraform plan
        if: github.event_name == 'pull_request'
      - run: terraform apply -auto-approve
        if: github.event_name == 'push'
      - run: terraform apply -auto-approve -invoke=action.prismabrowser_publish_draft.this
        if: github.event_name == 'workflow_dispatch' && inputs.publish
```

- `concurrency` keeps one run per tenant at a time.
- Store state in a remote backend, not in the runner.
- Protect the publish run with a GitHub environment that needs a reviewer.

## Next steps

- [Best practices](best-practices.md): ownership and workflow rules for teams.
- [Troubleshooting](troubleshooting.md): common plan and apply errors.
