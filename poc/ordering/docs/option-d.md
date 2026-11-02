# Option D: findings from the implementation

Option D keeps a policy's rules and sections inline in a container that lists them with sparse positions, and the container owns everything in it. It is implemented in `internal/optiond`:
- `orderpoc_policy_d`: a whole policy. Its `items` are rules and sections, each item exactly one of `rule` and `section`. One per policy.
- `orderpoc_section_d`: one section of a policy. Its `rules` are the section's rules.

There is no resource for a single rule: a rule exists only inside a container, so it always has a place.

A configuration manages a policy in exactly one of two ways, set by the provider's `management` attribute, and each way allows one resource:
- **`policy` (the default): the whole policy**, with one `orderpoc_policy_d`. A section resource is an error here, because a policy deletes any section it does not list.
- **`sections`: some sections only**, with `orderpoc_section_d` resources. A policy resource is an error. Top-level rules, other sections, and where the managed sections sit at the top level are left alone.

```hcl
resource "orderpoc_policy_d" "web" {
  policy = local.policy
  items = [
    { rule = { name = "allow_admins", description = "Allow admins", action = "allow", position = 10 } },
    { rule = { name = "block_tor", description = "Block Tor", action = "block", position = 20 } },
    {
      section = {
        name        = "engineering"
        description = "Engineering"
        position    = 30
        rules = [
          { name = "github", description = "GitHub", action = "allow", position = 10 },
          { name = "ssh_bastion", description = "SSH bastion", action = "allow", position = 20 },
        ]
      }
    },
    { rule = { name = "default_deny", description = "Default deny", action = "block", position = 40 } },
  ]
}
```

```hcl
resource "orderpoc_section_d" "engineering" {
  policy      = local.policy
  description = "Engineering"
  rules = [
    { name = "github", description = "GitHub", action = "allow", position = 10 },
    { name = "ssh_bastion", description = "SSH bastion", action = "allow", position = 20 },
  ]
}
```

Positions are whole numbers, lowest first, scoped to their container. It needs Terraform 1.11 or later, the first version with write-only attributes.

Everything here was measured with the provider against the mock API. The tests in `internal/provider/policy_d_test.go` and `internal/optiond` assert the same behaviour. Full examples of both ways are in `examples/option-d/policy` and `examples/option-d/sections`.

## What the API looks like, and what is only Terraform's

The mock API is shaped like the real one (`internal/mockapi`):
- A policy is **one flat list** in which rules and sections are siblings. A rule inside a section has a `sectionId`, and a section's rules always follow it directly.
- Every item has a stored `position`: its index in the list, so 0, 1, 2… over the whole policy, with no gaps. A rule at the top level, a section holding two rules, and a last rule are positions 0, 1, 2, 3, 4.
- An item has a **description, required and not unique, and no name**.
- Two calls change the order. `ReorderPolicy` takes every item of the policy once, as `{type, id, sectionId}` entries, and sets the order and the section of each rule. `ReorderSection` takes a section and its rules; a rule listed from somewhere else moves in. Both reject a list that is missing an item or names one that does not exist, and a rejected call changes nothing.
- A create puts the item at the end of its container. Nothing else can place it.

So two things in the configuration are Terraform's own and are never sent:
- **The sparse positions.** They only say which item comes before which. The provider turns a container's positions into one reorder call.
- **The names.** `name` is the key under which Terraform files an item in `placements`, and its identity (see below). What the API gets is the `description`.

This document describes keeping both in Terraform, with the provider as the translation layer. The configuration would not change if the API later stored sparse positions or required unique names, since the HCL already carries both.

## What is planned: `placements`

`items` and `rules` are **write-only**: they are read from the configuration and never stored in the plan or the state, so they never appear in a plan. What the plan shows is `placements`, a computed map keyed by each item's name, built from them:

```
~ placements = {
    ~ "allow_admins" = {
        ~ position = 10 -> 50
          # (5 unchanged attributes hidden)
      }
    # (3 unchanged elements hidden)
  }
```

A placement holds an item's `kind`, `position`, `item_id` and content (`description`, `enabled`, `action` for a rule; `description` and the section's `rules`, nested by name, for a section). `item_id` is computed: carried from the state by name, and unknown for a new name. It is called `item_id`, not `id`, because Terraform prints an unchanged attribute named `id`, `name` or `tags` in full, and the plan should hide it while it is unchanged. It still shows when it changes, which matters: a rule deleted in the UI and created again has a new id, and its container must place it (`TestPolicyD_RuleDeletedInTheUI`).

### Why a map, measured

The plan renderer needs a stable key to show one changed number as one line, and only a map has one. Shapes were measured in throwaway probe providers on the edit "move `allow_admins` from the first line to the last and change 10 to 50". Lines of plan for that attribute:

| Shape | The edit in the plan | Lines |
| --- | --- | --- |
| set of objects, or of nested attributes | the old element removed and the new one added, each printed in full | 21 |
| list of objects, or of nested attributes | every element between the old and new place rewritten: `~ name = "allow_admins" -> "block_tor"` and so on | 38 |
| map keyed by name, an unchanged `id` attribute inside | `~ "allow_admins" = { ~ position = 10 -> 50 }`, with the unchanged `id` object (6 lines) still printed | 12 |
| **map keyed by name, nothing named `id` inside** | `~ "allow_admins" = { ~ position = 10 -> 50 # (1 unchanged attribute hidden) }` | 7 |

A set never matches a changed element to its old value, and a list pairs elements by index only when the old and new lists have the same length. With different lengths it aligns them: an insert is a clean `+`. Moving a line and changing its number in a list of the same length is what cascades.

Two ways of writing a list of rules and sections were also measured, each computing the same `placements` from write-only input:

| Edit | Nested attributes (chosen) | `item` blocks |
| --- | --- | --- |
| change one number, line unchanged | 11 | 12 |
| allow_admins 10 -> 50, line moved to the end | 11 | 98 |
| insert a rule between the first two lines | 12 | 111 |
| insert a rule right before the section | 12 | 108 |
| delete an item | 11 | 99 |
| change the action of a rule inside the section | 17 | 18 |
| rename a rule | 17 | 18 |
| swap the section and a rule | 15 | 99 |
| add a rule inside the section | 17 | 42 |
| move two lines only, no number changed | **no change** | 29, an update that does nothing |

Blocks cannot be write-only, so their empty skeletons stay in the plan and shift by index on any structural edit. Attributes can be write-only, so nothing of `items` is planned.

### Where the numbers in `placements` come from

The server's positions are 0, 1, 2… over the whole policy, so they say nothing about the sparse numbers in the configuration. A refresh therefore keeps the numbers in the state and takes only the order from the server (`positionsFor` in `container.go`):
- Items in the longest run whose state positions still increase keep their state position, so what is where it was shows nothing in the plan.
- An item out of that run was moved outside Terraform. It gets a position between the items around it, so the plan shows it as the one that moved: `~ position = 5 -> 20`. When no whole number is free between its neighbours it gets none, which also differs from the configuration.
- When two items swap places in the UI, the plan cannot tell which one moved, and picks one deterministically.
- An item that came from another container is treated as moved.
- On import there is no state, and each container is numbered 10, 20, 30… in the live order.

A renumbering that keeps the order (10, 20, 30 to 100, 200, 300) is a change in the plan, one entry per changed number, and makes no call to the API (`TestPolicyD_RenumberMakesNoCall`).

## Written order is checked

The items must be written in position order, in the policy and in each section, or the plan fails and prints the order to write them in:

```
Error: Items out of order
"block_pastebin" (position 15) is written after "block_tor" (position 20). Write the items in position order:
  10 "allow_admins"
  15 "block_pastebin"
  20 "block_tor"
```

This does not cost a second apply. The configuration is write-only, so the plan never shows it, and moving a line while changing its number is one edit, one apply, one reorder and one entry in the plan (`TestPolicyD_MoveAndRenumber`). The check compares two items only once both names are known: Terraform validates first with values not yet evaluated, and an error that cannot name the items is worse than the same error one step later, in the plan. That also keeps it out of a destroy.

## Names, descriptions and identity

- **The name is the identity.** An item keeps its id while its name is unchanged; renaming it deletes it and creates a new one (`TestPolicyD_Lifecycle`).
- **The description is content.** Changing it, in the configuration or in the UI, is an update of the same rule with the same id (`TestPolicyD_NameIsNotSentToTheAPI`, `TestPolicyD_DescriptionEditedInTheUI`). Two items may share a description.
- **A refresh keeps the state's key for an item.** It does not take the key from the server, so a description edited in the UI shows as a change to that one item, and never as a rule that vanished and a new one that appeared.
- **Import has no unique handle.** With no state, an item is keyed by its description, and two items with the same description are told apart by their id: `"Allow"` and `"Allow#0RL…"` (`TestPolicyD_ImportKeysByDescription`). A configuration takes over what an import placed only when its names equal the descriptions; any other name creates a new item and deletes the imported one.
- **Renaming a key recreates the item**, since Terraform's `moved` blocks address resources, not the keys of one resource's map.
- **A lost state cannot find existing items by name.** Applying the same configuration from an empty state creates every item again and then deletes the originals as unlisted. Import first.

Unique names in the API would remove the last three: import and recovery by name, with readable keys, and one name shared by Terraform, the UI and the audit log.

## What the container does with what it lists

- **It creates, updates and deletes everything it lists.** A new item is created at the end of its container and put in place by the reorder that follows, in the same apply, so a new rule is briefly live at the end of its container.
- **A rule moved between the sections of one policy, or between a section and the top level, keeps its id**, when it is the only rule of that name in the policy (`TestPolicyD_Sections`). In `management = "sections"` each `orderpoc_section_d` sees only its own state, so a rule moved between two section resources is recreated.
- **Content changes are one entry and one `UpdateRule`.** `placements` carries the content, so a changed `action` is `~ action = "allow" -> "block"` under the rule's name, inside the section's entry for a rule in a section.
- **Destroying a container deletes everything in it**, including an item it found that it does not list.
- **Importing** a container fills `placements` from the live policy with every item's content, so a configuration whose names equal the descriptions takes them over by name and id, with no write (`TestPolicyD_Import`, `TestPolicyD_AdoptByImport`).

## The plan

| Edit | Plan |
| --- | --- |
| Insert a rule at 15 | one new entry `+ "name" = { position = 15, action = ..., item_id = (known after apply) ... }` |
| Change a number | `~ position = 10 -> 50` under the item's name, nothing else |
| Swap two numbers | two such lines |
| Renumber without changing the order | one such line per number, and no API call |
| Move a line in the file | no change from the file's order; the order check still applies |
| Delete an item | one `- "name" = { ... }` |
| Rename a rule | the old key out and the new key in |
| Change a rule's content or description | `~ action = "allow" -> "block"` under its name (inside the section's entry for a rule in a section) |
| Move a rule into a section | the entry leaves one place and joins another, the id unchanged |
| An item dragged elsewhere in the UI | `~ position = 5 -> 20` under its name, and apply puts it back (`TestPolicyD_UIReorder`) |

Unchanged entries are hidden: the plan shows only the entries that changed.

## API calls per edit

Writes only, from the call log:

| Edit | Calls |
| --- | --- |
| Insert a rule | `CreateRule`, then `ReorderPolicy` |
| Change a number so the order changes | `ReorderPolicy` |
| Renumber, order unchanged | none |
| Change a rule's content or description | `UpdateRule` |
| Rename a rule that was last | `DeleteRule`, then `CreateRule`; no reorder, since it lands where it belongs |
| Move a rule into another section | `ReorderPolicy` |
| Delete a rule | `DeleteRule` |
| Delete a section with its rules | `DeleteRule` per rule, then `DeleteSection`: one apply |
| Delete a section, keep its rules (written at the top level instead) | `ReorderPolicy`, then `DeleteSection`: one apply (`TestPolicyD_DeleteSectionKeepRules`) |
| Insert a rule with a section resource | `CreateRule`, then `ReorderSection` |

**Reads per plan.** A container reads the paged listing once and `GetRule` for each rule it holds. Applying also reads the listing before it orders. A new section is created at the end of the policy, empty, where it affects nothing until it is placed.

## Items made outside Terraform: deleted

A container owns everything in it. Each has a computed `unlisted` map, filled from the live listing, of the items in it that the configuration does not list, including live rules inside a section that the section's `rules` do not list. The plan shows them leaving, and a warning names what apply deletes:

```
~ unlisted = {
    - "0RLXC3C0HZ8VS10CC4P02KMAE6DZ0" = "rule UI rule" -> null
  }

Warning: Apply deletes items this configuration does not list
```

- With `management = "policy"`, the policy deletes unlisted top-level rules and sections (with their rules), and unlisted rules inside its sections (`TestPolicyD_Strays`).
- With `management = "sections"`, only the managed sections delete anything. A rule made at the top level, or in a section with no resource, is left alone (`TestPolicyD_ManagingSections`).

## Checks that span resources

Each resource is planned on its own, so the one check that needs another resource, two policy resources for one policy, uses a record shared inside the provider process (`internal/optiond/registry.go`). It fails only on two entries that contradict each other, never on an entry being absent: the apply step re-plans only changed resources in a fresh process, so the record can be missing entries there, and that can only hide a problem, never invent one (the reasoning that disqualified option B's absence checks, `option-b.md`). The `management` setting is a different kind of fact: a provider setting reaches every provider process, so a rule that depends on it can be an error.

| Check | Caught at |
| --- | --- |
| An item that holds none or both of `rule` and `section` | plan |
| A rule without a name, a description, an action or a position; an action other than `allow` or `block`; a position below 1 | plan |
| An empty description | plan |
| A position used twice in one container | plan |
| Items not written in position order | plan |
| Two items with one name in one container | plan |
| Two `orderpoc_policy_d` for one policy | plan |
| `orderpoc_policy_d` with `management = "sections"`, or `orderpoc_section_d` with `management = "policy"` | plan |

Not seen: anything managed by a different Terraform state, and a conflict hidden by `-target`.

## Ordering

A container puts its items in order itself, with one reorder call built from the configuration (`order.go`):
- **The policy resource** lists every item of the policy for `ReorderPolicy`: its top-level items by position, each section followed by its rules by position, and the rules' sections taken from where the configuration puts them.
- **A section resource** lists the section's rules by position for `ReorderSection`. A listed rule that is somewhere else moves in.
- **What the configuration does not know stays where it is.** A rule made in the UI since the plan stays in its section after the rules the configuration lists; a section about to be deleted stays at the end. The API would reject a list without them.
- **No call when the order is already right.** The list is compared with a fresh read first.
- **A stale list is rebuilt.** If the API answers that the list no longer matches the policy (something was added or removed meanwhile), the list is built again from a fresh read, up to five times.
- **The result is verified.** After ordering, every listed item must be in its place, in its section. An item that two containers both list fails here, naming it.

Because the API is told only the order, a swap, a rotation and a rule leaving a section while another takes its number are each one reorder (`TestPolicyD_TieDuringApply`, `TestPolicyD_MoveOutAndReusePosition`). There are no ties to wait out and nothing to park.

## Concurrent writes

Every write is a policy write and Terraform applies resources in parallel, so every write retries the concurrent-write rejection (`TestPolicyD_ConcurrentWrites`). A reorder lists every item of the policy, so it is also the write most exposed to a change made at the same moment, which is what rebuilding a stale list is for.

## Known limits

- Needs Terraform 1.11 or later, and names are unique within a container, since they are the keys of `placements`.
- Deletion is the default, so a container also deletes an item another Terraform state manages if it sits unlisted there.
- With `management = "sections"`, a rule moved in the UI from one managed section into another is unlisted in the second and missing from the first: apply deletes it from the second and creates the configured one again in the first.
- With `management = "sections"`, a rule moved between two section resources in the configuration is recreated, with a new id.
- A rule cannot be managed on its own: it needs a container. Managing one rule of a section means managing the section.
- `management` is one more setting. It is what lets "a section resource only with `sections`" be an error: a provider setting reaches every provider process, which a record of other resources does not.
- The sparse numbers live in the state alone. Someone using the UI or the API directly never sees them, and a lost state loses them; an import numbers every container 10, 20, 30…
- A new item is live at the end of its container for the moment between its create and the reorder that follows.
- Names are Terraform's own and the API has no unique handle for an item; see "Names, descriptions and identity".
- Editor completion inside the nested attributes of `items` and `rules` is unconfirmed: a provider installed through `dev_overrides` gives the language server no schema, so it could not be tested here. The alternative that completes for certain, blocks, was measured and rejected for its plan noise.

## Example

`examples/option-d/policy` manages the whole policy, and `examples/option-d/sections` manages two sections. To see an insert in the first, uncomment `block_pastebin` and run `terraform plan`.

`pocctl` plays the part of someone using the UI. To see a drag, list the policy with `pocctl list web-access`, reorder it with `pocctl reorder-policy` and run `terraform plan`: the moved item is the only entry.
