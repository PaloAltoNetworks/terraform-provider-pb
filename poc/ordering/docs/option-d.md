# Option D: findings from the implementation

Option D keeps rules and sections as independent resources, like B and C, but takes the position off the rule. A container lists its members with sparse positions, and owns everything in it. It is implemented in `internal/optiond`:
- `orderpoc_rule_d`: one rule's content. No position, no section.
- `orderpoc_section_d`: a section, and its rules with their positions.
- `orderpoc_policy_d`: the top level of a policy, its rules and sections with their positions. One per policy, optional.

A configuration manages a policy in exactly one of two ways, set by the provider's `management` attribute:
- **`policy` (the default): the whole policy.** One `orderpoc_policy_d`, every `orderpoc_section_d` and every `orderpoc_rule_d`.
- **`sections`: some sections only.** `orderpoc_section_d` and their rules, no `orderpoc_policy_d`. Top-level rules, other sections, and where the managed sections sit at the top level are left alone.

```hcl
resource "orderpoc_rule_d" "github" {
  policy = local.policy
  name   = "github"
  action = "allow"
}

resource "orderpoc_section_d" "engineering" {
  policy = local.policy
  name   = "engineering"
  items = [
    { id = orderpoc_rule_d.github, position = 10 },
    { id = orderpoc_rule_d.ssh_bastion, position = 20 },
  ]
}

resource "orderpoc_policy_d" "web" {
  policy = local.policy
  items = [
    { id = orderpoc_rule_d.allow_admins, position = 10 },
    { id = orderpoc_rule_d.block_tor, position = 20 },
    { id = orderpoc_section_d.engineering, position = 30 },
    { id = orderpoc_rule_d.default_deny, position = 40 },
  ]
}
```

D is option B with positions instead of list order. Positions are whole numbers, lowest first, scoped to their container, as in C. Like C, **D does not run on today's API**: it needs the mock API's `positions` extension.

Everything here was measured with the provider against the mock API. The tests in `internal/provider/policy_d_test.go` assert the same behaviour. Full examples of both ways are in `examples/option-d/policy` and `examples/option-d/sections`.

## `items` and `placements`

The configuration lists a container's members in `items`, a list of `{ id = <resource>, position = N }`. Terraform converts the resource to `{id, name, policy, type}` and drops the rest, so no id is ever typed, and the name is known at plan time even before the id is. Rules and sections share the element: `type` is a constant on both resources, so a container can tell them apart at plan time.

`items` is **write-only**: it is read from the configuration and never stored in the plan or the state, so it never appears in a plan. What the plan shows is `placements`, a computed map keyed by each item's name, built from `items`:

```
~ placements = {
    ~ "allow_admins" = {
        ~ position = 10 -> 50
          # (1 unchanged attribute hidden)
      }
    # (3 unchanged elements hidden)
  }
```

Why not show `items` itself: the plan renderer needs a stable key to show one changed number as one line, and only a map has one. Nine shapes were measured on eight edits in a throwaway probe provider. The edit was your 10 -> 50 move of `allow_admins` from the first line to the last, and the plan sizes below are lines of plan for that one attribute:

| Shape of the attribute | The edit in the plan | Lines |
| --- | --- | --- |
| set of objects, or of nested attributes | the old element removed and the new one added, each printed in full | 21 |
| list of objects, or of nested attributes | every element between the old and new place rewritten: `~ name = "allow_admins" -> "block_tor"` and so on | 38 |
| map of objects keyed by name, reference attribute named `id` | `~ "allow_admins" = { ~ position = 10 -> 50 }`, with the unchanged `id` object (6 lines) still printed | 12 |
| **map of objects keyed by name, reference attribute named `ref`** | `~ "allow_admins" = { ~ position = 10 -> 50 # (1 unchanged attribute hidden) }` | 7 |
| map of bare numbers keyed by `(rule.name)` | `~ "allow_admins" = 10 -> 50`, but no typed id reaches the provider | 4 |

A set never matches a changed element to its old value, and a list pairs elements by index only when the old and new lists have the same length. With different lengths it aligns them: an insert is a clean `+`, and your move plus one extra item appended to the list rendered as just `-` and `+`. Moving a line and changing its number in a list of the same length is what cascades.

Terraform prints an unchanged attribute in full only when it is named `id`, `name` or `tags`, so the reference inside a placement is called `ref`, which lets the plan hide it. It still shows when it changes, which matters: a rule deleted in the UI and created again by its resource has a new id, and the container must place it. Without the id in `placements` that would be invisible, and the rule would stay at the bottom (`TestPolicyD_RecreatedRuleIsPlaced`).

What this costs:
- **Needs Terraform 1.11 or later**, the first version with write-only attributes.
- **Names are unique within a container.** A name is the key, so two items of one container cannot share one. Validation rejects it at plan time. A name is the identity, as in option A: renaming a rule removes one key and adds another in the plan.
- **Written order is not checked and not shown.** The positions set the order, so the lines can be written in any order. An earlier version warned when lines were out of position order. That needed a list, and a list cascades.
- **A change to `items` that changes no placement plans as nothing**: moving a line to another place in the file is no change.
- **Importing** a container fills `placements` from the live policy, and `items` stays empty until the configuration is applied.

## The plan

| Edit | Plan |
| --- | --- |
| Insert `block_pastebin` at 15 | `+ orderpoc_rule_d.block_pastebin`, and one new entry `+ "block_pastebin" = { position = 15, ref = { ... } }` in the policy's placements |
| Reorder: change a number | `~ position = 10 -> 50` under the item's name, nothing else |
| Swap two numbers | two such lines |
| Move a line in the file | no change: the file's order carries no meaning |
| Delete an item | one `- "name" = { ... }` |
| Rename a rule | the old key out and the new key in |
| Move into a section | one element leaves the policy's list, one joins the section's |
| Edit content | only the rule's own resource changes |

Unchanged entries are hidden: the plan shows only the entries that changed.

## API calls per edit

Writes only, from the call log:

| Edit | Calls |
| --- | --- |
| Insert a rule | `CreateRuleAt` at the bottom, then `PlaceRule` by its container |
| Reorder, including moving an item across its neighbours | `PlaceRule`, one call |
| Move into a section | `PlaceRule`, by the section; the policy has nothing left to do |
| Edit content | `UpdateRule` |
| Swap or rotate in one container | a `PlaceRule` per item, plus a park for each that hit a tie |
| Delete a section, keep its rules | one apply |
| Delete a section with its rules | one apply |

**Reads per plan.** A no-op plan of the example costs 7 calls: one `GetRule` per rule (5) and one `ListPolicy` per container (2). That is the same as option B.

**A new rule is never live in a wrong place that matters.** It is created at the bottom of the top level, under the final deny, and its container then moves it into place. It is created after a gap (the highest position plus 1000), not at the next free ten. A first version used the next free ten, and a rule that no list mentions took position 30, which the configuration gave to `engineering`, so the policy could not place it. New sections are created the same way.

## Items made outside Terraform: deleted

A container owns everything in it. Each has a computed `unlisted` map, filled from the live listing, of the items in it that the configuration does not list. The plan shows them leaving, and a warning names what apply deletes:

```
~ unlisted = {
    - "0RLXC3C0HZ8VS10CC4P02KMAE6DZ0" = "rule ui_rule" -> null
  }

Warning: Apply deletes items this configuration does not list
```

- With `management = "policy"`, the policy deletes unlisted top-level rules and sections (with their rules), and each section deletes unlisted rules in it.
- With `management = "sections"`, only the managed sections delete anything. A rule made at the top level, or in a section with no resource, is left alone (`TestPolicyD_ManagingSections`).

## A rule defined but listed nowhere

A rule that has a resource but is in no list is never deleted, since its resource would create it again on the next apply. Instead:
- **With `management = "policy"`, the plan fails.** The container that holds the rule finds it unlisted, and the rule's own resource records that it is defined here. Whichever plans second fails the plan, naming it:

  ```
  Error: Item defined but not listed
  orderpoc_rule_d "audit" (0RL…) is in orderpoc_policy_d "web-access", which does not list it. It is not deleted
  because it is defined in this configuration. List it in a container (orderpoc_policy_d "web-access" or another
  one), or remove the resource.
  ```

  Listing it in a section fixes it in one apply. The policy skips a top-level item that a section lists, because every section is planned before the policy, which lists them all.
- **With `management = "sections"`, the plan only warns** ("Rule is in no section"). An error would block the fix: the section that will list the rule is planned after the rule, so when the rule checks where it sits, it cannot tell that a section is about to take it.
- **In both, only from the next plan.** The plan that creates the rule cannot know whether a list mentions it, because the rule has no id yet. That is option B's limit, and the rule waits at the bottom, under the final deny, in the meantime.

A rule dropped from a section's list while its resource stays is left in the section (containers only pull, never push, as in B), and the next plan fails the same way.

## Checks that span resources

Each resource is planned on its own, so these use a record shared inside the provider process (`internal/optiond/registry.go`). Every check fails only on two entries that contradict each other, never on an entry being absent. The apply step re-plans only changed resources in a fresh process, so the record can be missing entries there, and that can only hide a problem, never invent one. That is the reasoning that disqualified option B's absence checks (`option-b.md`).

| Check | Caught at |
| --- | --- |
| A position used twice in one list | plan |
| An item listed twice, or two items with one name, in one list | plan |
| A section listed inside a section | plan |
| An item of another policy | plan |
| An item listed by two containers | plan, for existing items |
| Two `orderpoc_policy_d` for one policy | plan |
| An `orderpoc_section_d` the policy does not list | plan |
| `orderpoc_policy_d` with `management = "sections"` | plan |
| A rule defined but listed nowhere | the next plan |

Not seen: anything managed by a different Terraform state, and conflicts hidden by `-target`.

## Placing

A container places all its items itself, one after another, so a swap would block on its first move. An item that hits a tie is parked after the last position of its container, freeing its spot, and placement runs again until every item is in place.

**A rule leaving a section while the section reuses its position** (`TestPolicyD_MoveOutAndReusePosition`): the section applies first, because the policy lists it, and the rule still holds the spot. The section waits briefly in case a parallel container takes the rule, then parks the rule it no longer lists, and the policy takes it afterwards. One apply, a fraction of a second slower.

**Deleting a section.** A section lists its rules, so Terraform destroys it before them. Its `Delete` moves its remaining rules to the bottom of the top level and then deletes it, as in B. Both "keep the rules" and "delete them too" take one apply.

## Concurrent writes

Every write is a policy write and Terraform applies resources in parallel, so every write retries the concurrent-write rejection, as in B and C (`TestPolicyD_ConcurrentWrites`).

## Known limits

- A rule listed nowhere is caught on the next plan, not the first.
- Deletion is the default, so a container also deletes an item another Terraform state manages if it sits unlisted there, as in option A.
- A rule moved in the UI into another container shows as unlisted there, and the plan fails until it is moved back. Option B has the same limit.
- With `management = "sections"`, a rule in no section is a warning, not an error.
- `management` is one more setting. It is what makes the "in no section" check reliable: a provider setting reaches every provider process, which a record of other resources does not.

## Example

`examples/option-d/policy` manages the whole policy, and `examples/option-d/sections` manages two sections. To see an insert in the first, uncomment `block_pastebin` (the resource and its line in `orderpoc_policy_d.web`) and run `terraform plan`.
