---
page_title: "Getting started, part 1: your first resource"
subcategory: ""
description: |-
  Install the provider and create, change and destroy your first object, a custom application.
---

# Getting started, part 1: your first resource

This guide takes about ten minutes. You will configure the provider, create a custom application
with Terraform, change it, and delete it. Nothing here touches your existing policy.

A custom application is a named set of URL patterns, for example everything under `wiki.example.com`.
It is a good first object because it has no ordering and no priority, and it needs only two attributes.

## Prerequisites

- Terraform 1.5 or later (1.14 or later to publish the draft from Terraform).
- A service account that can write to the tenant: its client ID, client secret and the tenant's TSG ID.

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

provider "pb" {}
```

The provider reads its credentials from environment variables, which keeps them out of the configuration:

```shell
export PB_CLIENT_ID="<client id>"
export PB_CLIENT_SECRET="<client secret>"
export PB_TSG_ID="<tsg id>"
```

Then run `terraform init`.

## 2. Describe a custom application

Add this to `main.tf`:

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

## 5. Delete it

```shell
terraform destroy
```

The application is removed from the tenant.

## Next steps

- [Getting started, part 2: a section with rules](getting-started-part-2.md): manage a section and the rules inside it.
- [Import a single object](import-a-single-object.md): bring something created in the console under Terraform.
- Every change Terraform makes goes to the tenant's draft configuration, and nothing reaches users
  until the draft is published. Publish from Terraform with the `pb_publish_draft` action, or from the console.
