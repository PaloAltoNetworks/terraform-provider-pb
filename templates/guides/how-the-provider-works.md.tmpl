---
page_title: "How the provider works"
subcategory: "Get started"
description: |-
  The Prisma Browser policy model in Terraform terms: policy types, sections, rules and positions, the draft and publish cycle, and what Terraform deletes.
---

# How the provider works

**Goal:** know what each resource type controls and what Terraform changes or deletes, before you point it at a real tenant.

## Terms

| Term | Meaning |
|---|---|
| Policy type | One of the four Prisma Browser policies: `sign-in`, `security`, `access-and-data`, `customization`. |
| Rule | One entry in a policy type. The Prisma Browser evaluates rules top to bottom. |
| Section | A named, ordered group of rules inside a policy type. |
| Top level | The ordered list of standalone rules and sections in one policy type. |
| Object | One item on the tenant: a rule, a section, a user group, and so on. |
| Resource type | The Terraform type that manages one kind of object, such as `prismabrowser_user_group`. |
| Draft | The configuration every resource writes to. Users never see it. |
| Active configuration | The published configuration that the Prisma Browser enforces. |

## The model

```
Tenant
├── Objects ............................. prismabrowser_user_group, prismabrowser_device_group, prismabrowser_custom_application
└── Policy type (x4)
    └── Top level, ordered .............. prismabrowser_policy_positions (one per policy type)
        ├── Standalone rule ............. pb_<type>_rule
        └── Section, ordered ............ pb_<type>_section
            └── Rule .................... pb_<type>_rule
```

`<type>` is `sign_in`, `security`, `access_and_data` or `customization`.

## Draft and publish

1. `terraform apply` writes to the draft.
2. Publishing makes the whole draft the active configuration. Run the `prismabrowser_publish_draft` action or publish from Strata Cloud Manager.
3. The Prisma Browser enforces the active configuration.

!> Publishing is tenant-wide. It publishes **every** unpublished change in the draft, including edits made in Strata Cloud Manager that Terraform did not make.

## What Terraform owns

Terraform changes only objects in its state. Two resource types also own a complete list, and remove what the list leaves out:

| Resource type | Owns | An item it does not list is |
|---|---|---|
| `pb_<type>_rule` | One rule | Not applicable |
| `pb_<type>_section` | The section and the ordered list of its rules | **Deleted** (the rule itself, not only its place) |
| `prismabrowser_policy_positions` | The ordered top level of one policy type | **Deleted** (the rule or the section) |
| `prismabrowser_user_group`, `prismabrowser_device_group`, `prismabrowser_custom_application` | One object | Not applicable |

A rule created on its own goes to the top of its policy type, where it is evaluated first. Create rules as `mode = "disabled"` until they are placed where you want them.

The **baseline rule** of each policy type is handled by the provider. You never declare it.

## Next steps

- [Choose what Terraform manages](choose-what-terraform-manages.md): match these resource types to how much of the tenant you want in code.
