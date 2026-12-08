---
page_title: "Getting started, part 1: your first resource"
subcategory: ""
description: |-
  Install the provider and create, change and destroy your first object, a custom application.
---

# Getting started, part 1: your first resource

This guide takes about ten minutes. You will configure the provider, create a custom application
with Terraform, change it, publish it, and delete it. Nothing here touches your existing policy.

A custom application is a named set of URL patterns, for example everything under `wiki.example.com`.

### Note

Every change Terraform makes goes to the tenant's draft configuration, and nothing reaches users
until the draft is published. Publish from Terraform with the `pb_publish_draft` action, or from the console.

## Prerequisites

- Terraform 1.5.
- A service account that can write to the tenant: its client ID, client secret and the tenant's TSG ID.

## 1. Configure the provider

Create an empty folder with a `provider.tf`:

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

To skip the typing, [download a template folder](https://terraform.dev-us.talon-sec.com/downloads/getting-started.zip) with all four files of this guide, including step 2's `main.tf`. Fill in `terraform.tfvars` and run `terraform init`.

## 2. Describe a custom application

Create a `main.tf` in the same folder:

```terraform
resource "pb_custom_application" "wiki" {
  name = "getting-started-wiki"
  urls = ["*://wiki.example.com/*"]
}
```

Write each URL in the form the server stores: a `*`, `http` or `https` scheme, lowercase, no `www.`,
and no query string or fragment. Terraform rejects any other form at plan time.

## 3. Create it

```shell
terraform plan
```

The plan lists the application Terraform will create and ends with:

```
Plan: 1 to add, 0 to change, 0 to destroy.
```

Nothing has been created yet. Apply it:

```shell
terraform apply
```

Type `yes` when asked. Open the custom applications page in the Prisma Browser console: `getting-started-wiki` is there.

## 4. Change it

Add a second URL and a description:

```terraform
resource "pb_custom_application" "wiki" {
  name        = "getting-started-wiki"
  description = "My first Terraform-managed application"
  urls = [
    "*://wiki.example.com/*",
    "https://static.example.com/wiki/*",
  ]
}
```

Run `terraform apply` again. The plan shows `1 to change`, and only the two edited attributes differ.
Refresh the console page to see the change.

Terraform now owns this application: an edit made in the console is reverted by the next `terraform apply`.

## 5. Publish the draft

Run this step on a test tenant: publishing is tenant-wide. It takes the whole draft, not only what Terraform
created, so any other unpublished change on the tenant goes live with it. Before you publish, open the
draft in the Prisma Browser console and check that it holds nothing but this guide's application.

Add the publish action to `main.tf`:

```terraform
action "pb_publish_draft" "this" {
  config {
    description = "Published from the getting-started guide"
  }
}
```

An action does nothing during a normal `terraform apply`. It runs only when you ask for it by name:

```shell
terraform apply -invoke=action.pb_publish_draft.this
```

The draft becomes the tenant's active configuration, and the description is recorded in the configuration
history next to the published version. The action needs Terraform 1.14 or later. On an earlier version,
publish the draft from the console instead, here and in step 7.

## 6. Delete it

```shell
terraform destroy
```

Type `yes` when asked. The application is removed from the draft, but the active configuration still has it:
Terraform's changes stay in the draft until you publish.

## 7. Publish again

```shell
terraform apply -invoke=action.pb_publish_draft.this
```

The application is now gone from the active configuration too.

## Next steps

- [Getting started, part 2: a section with rules](getting-started-part-2.md): manage a section and the rules inside it.
- [Import a single object](import-a-single-object.md): bring something created in the console under Terraform.
