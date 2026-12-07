---
page_title: "Getting started, part 2: a section with rules"
subcategory: ""
description: |-
  Create a sign-in section and three rules inside it, all managed by Terraform.
---

# Getting started, part 2: a section with rules

In [Getting started, part 1](getting-started-part-1.md) you managed a single custom application. Here you will build
something with structure: a sign-in section holding three rules, all managed by Terraform.

A section is a named group of rules in a policy. The order of the rules inside it is the order they are
evaluated in, first rule first. You will build it up one rule at a time and watch each plan.

## Prerequisites

A folder with the provider configured as in
[step 1 of part 1](getting-started-part-1.md#1-configure-the-provider) and `terraform init` already run.
Part 1 is not required: nothing here uses its custom application.

Everything here goes to the tenant's draft configuration, and nothing reaches users until the draft is published.
This guide never publishes it. Every rule below is created with `mode = "disabled"`.

## 1. A section with its first rule

Add this to `main.tf`:

```terraform
resource "pb_sign_in_rule" "first" {
  name   = "getting-started-first"
  mode   = "disabled"
  action = "allow"

  scope = {
    users = { is_any = true }
  }
}

resource "pb_sign_in_section" "getting_started" {
  name = "Getting started"

  items = [
    { id = pb_sign_in_rule.first.id, name = pb_sign_in_rule.first.name },
  ]
}
```

The section lists its rules in `items`. Each item points at a rule through a reference, `pb_sign_in_rule.first.id`,
so Terraform knows to create the rule before the section that holds it. The `name` of an item is a label that shows in
the plan; referencing the rule's own name keeps it in step.

```shell
terraform apply
```

The plan ends with `Plan: 2 to add, 0 to change, 0 to destroy.` Open the sign-in policy in the Prisma Browser console:
the section `Getting started` holds the rule `getting-started-first`.

## 2. Add a second rule

Add a rule, and list it in the section after the first one:

```terraform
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

```shell
terraform apply
```

The plan ends with `Plan: 1 to add, 0 to change, 0 to destroy.`, and shows the section being updated in place: the rule
is created, then added to the section.

## 3. Add a third rule

Same again. Add the rule:

```terraform
resource "pb_sign_in_rule" "third" {
  name   = "getting-started-third"
  mode   = "disabled"
  action = "block"

  scope = {
    users = { is_any = true }
  }
}
```

And list it last in the section:

```terraform
  items = [
    { id = pb_sign_in_rule.first.id, name = pb_sign_in_rule.first.name },
    { id = pb_sign_in_rule.second.id, name = pb_sign_in_rule.second.name },
    { id = pb_sign_in_rule.third.id, name = pb_sign_in_rule.third.name },
  ]
```

Run `terraform apply`. The section now holds three rules, in the order of the list, and Terraform manages the
section and every rule in it.

To reorder them, change the order of `items` and apply: the plan shows only the section changing.

## 4. What Terraform now owns

- A rule listed in `items` moves into the section, even if it sits elsewhere in the policy.
- A rule someone adds to the section in the console is deleted by the next `terraform apply`,
  because `items` is the complete list.
- The section itself sits at a position in the policy that the server chooses. To place it among the
  policy's other rules and sections, use `pb_policy_positions`. It manages the policy's complete top level and deletes
  anything it does not list, so read its [documentation](../resources/policy_positions.md) before using it.

## 5. Clean up

```shell
terraform destroy
```

Terraform deletes the section and the three rules from the draft.

## Next steps

- [Import a single object](import-a-single-object.md): bring a rule created in the console under Terraform.
- [Import your existing configuration](import-your-existing-configuration.md): bring a whole tenant's policy under Terraform.
