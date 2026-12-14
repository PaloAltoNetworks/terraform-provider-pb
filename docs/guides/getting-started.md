---
page_title: "Getting started"
subcategory: "Get started"
description: |-
  Configure the Prisma Browser provider, create a custom application, then build a policy section with two rules. About 10 minutes.
---

# Getting started

**Goal:** configure the provider and manage your first Prisma Browser objects with Terraform. You create,
change and delete a custom application, then build a sign-in section that holds two rules. It takes about 10 minutes.

~> Every change Terraform makes goes to the tenant's **draft** configuration. Nothing reaches users until the draft is published. This guide never publishes, and every rule it creates is disabled.

## Before you begin

- Terraform 1.5 or later.
- A Strata Cloud Manager service account with write access to Prisma Browser: its client ID, its client secret, and the tenant's TSG ID.
- A test tenant, if you have one.

## 1. Configure the provider

[Download this folder](https://terraform.dev-us.talon-sec.com/downloads/getting-started.zip) and set your credentials in its `terraform.tfvars`.
To create the files yourself instead, make an empty folder and add a `provider.tf`:

```terraform
terraform {
  required_providers {
    pb = {
      source  = "terraform.dev-us.talon-sec.com/paloaltonetworks/pb"
      version = ">= 0.1.0"
    }
  }
}

provider "pb" {
  client_id     = var.client_id
  client_secret = var.client_secret
  tsg_id        = var.tsg_id
}
```

Declare the variables in a `variables.tf`:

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

Set the values in a `terraform.tfvars`, which Terraform reads automatically:

```terraform
client_id     = "<client id>"
client_secret = "<client secret>"
tsg_id        = "<tsg id>"
```

-> **Prefer environment variables?** Leave the attributes out of the provider block and export `PB_CLIENT_ID`, `PB_CLIENT_SECRET` and `PB_TSG_ID` (and optionally `PB_ENDPOINT` and `PB_AUTH_URL`). The provider reads them when an attribute is not set. This suits CI pipelines.

`terraform.tfvars` holds your client secret in plain text. Before you go on, add a `.gitignore` so the secret and the Terraform state never reach version control:

```
# Secrets
*.tfvars

# Terraform state and local files
*.tfstate
*.tfstate.*
.terraform/
```

~> Do this even if the folder is not a Git repository yet. Once it becomes one, the first `git add .` commits the secret.

Run `terraform init`. To pick up a newer build later, run `terraform init -upgrade`. The published versions are listed at
[/v1/providers/paloaltonetworks/pb/versions](https://terraform.dev-us.talon-sec.com/v1/providers/paloaltonetworks/pb/versions).

## 2. Create a custom application

A custom application is a named set of URL patterns that rules can reference. Create a `main.tf` in the same folder:

```terraform
resource "pb_custom_application" "example" {
  name           = "internal-wiki"
  description    = "Company wiki and its static assets"
  classification = "Sanctioned"
  category       = "Productivity Tools"

  # Write each url in the form the server stores: a *, http or https scheme,
  # lowercase, no www., and no query string or fragment.
  urls = [
    "*://wiki.example.com/*",
    "https://static.example.com/wiki/*",
  ]
}
```

Terraform rejects a URL in any other form at plan time.

Run `terraform plan`. Expect:

```
Plan: 1 to add, 0 to change, 0 to destroy.
```

Run `terraform apply` and type `yes`.

**Verify:** in Strata Cloud Manager, open the Prisma Browser custom applications page. `internal-wiki` is listed.

## 3. Change it

Edit the description and add a third URL:

```terraform
resource "pb_custom_application" "example" {
  name           = "internal-wiki"
  description    = "Company wiki, its static assets and its docs"
  classification = "Sanctioned"
  category       = "Productivity Tools"

  urls = [
    "*://wiki.example.com/*",
    "https://static.example.com/wiki/*",
    "https://docs.example.com/wiki/*",
  ]
}
```

Run `terraform apply`. The plan shows `1 to change`, and only the two edited attributes differ.

Terraform now owns this application. A change made in Strata Cloud Manager is reverted by the next `terraform apply`.

## 4. Build a section with two rules

A **section** is a named, ordered group of rules inside a policy. The Prisma Browser evaluates rules first to last.
Add two disabled sign-in rules and a section that lists them:

```terraform
resource "pb_sign_in_rule" "first" {
  name   = "getting-started-first"
  mode   = "disabled"
  action = "allow"

  scope = {
    users = { is_any = true }
  }
}

resource "pb_sign_in_rule" "second" {
  name   = "getting-started-second"
  mode   = "disabled"
  action = "prompt"

  scope = {
    users = { is_any = true }
  }
}

resource "pb_sign_in_section" "getting_started" {
  name = "Getting started"

  items = [
    { id = pb_sign_in_rule.first.id, name = pb_sign_in_rule.first.name },
    { id = pb_sign_in_rule.second.id, name = pb_sign_in_rule.second.name },
  ]
}
```

`items` is the complete, ordered list of rules in the section. Each item references a rule, so Terraform creates the
rules before the section. `name` is a label for the plan.

Run `terraform apply`. Expect `Plan: 3 to add, 0 to change, 0 to destroy.`

**Verify:** open the sign-in policy in Strata Cloud Manager. The `Getting started` section holds both rules, `getting-started-first` first.

## 5. Reorder the rules

Swap the two lines in `items` and run `terraform apply`. The plan changes only the section; the rules are untouched.

!> `items` is the complete list. A rule someone adds to this section in Strata Cloud Manager is **deleted** by the next `terraform apply`. See [Choose what Terraform manages](choose-what-terraform-manages.md) before you manage a real section.

## 6. Clean up

```shell
terraform destroy
```

Terraform deletes the section, the two rules and the custom application from the draft.

## Next steps

- [How the provider works](how-the-provider-works.md): the policy model, draft and publish, and what Terraform deletes.
- [Choose what Terraform manages](choose-what-terraform-manages.md): pick one section, one policy type, or objects only.
- [Import existing configuration](import-existing-configuration.md): bring what you built in Strata Cloud Manager under Terraform.
- [Publish and CI/CD](publish-and-ci-cd.md): send the draft to users and run Terraform from a pipeline.
- [Prisma Browser developer docs](https://pan.dev/prisma-browser/) on pan.dev: the API reference and API guides, for anything this provider does not cover yet.
