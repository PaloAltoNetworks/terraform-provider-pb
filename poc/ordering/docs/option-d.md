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

## The list element

Each element is `{ id = <resource>, position = N }`. Terraform converts the resource to `{id, name, policy, type}` and drops the rest, so no id is ever typed, and the name is known at plan time even before the id is. Rules and sections share the element: `type` is a constant on both resources, so a container can tell them apart at plan time.

Two schema choices decide how the plan reads, and both were measured:
- **A plain list attribute, not a nested attribute.** Terraform diffs a nested attribute's elements index by index. With `items` as a nested attribute, inserting `block_pastebin` second rewrote every later element, which is option A's ripple. A plain list is diffed by matching elements, so the same insert is one new element.
- **The reference is called `id`.** A position change that keeps the line in place is an update of one element, and Terraform hides that element's unchanged attributes, except ones named `id`, `name` or `tags`. Under any other name (`item` was tried), changing `block_tor` from 20 to 25 showed only `~ position = 20 -> 25`. Named `id`, the rule is printed next to the change:

  ```
  ~ {
        id       = {
            id     = "0RL71CS8ZZDH0N4FJN9WX7BZJ8AMZ"
            name   = "block_tor"
            policy = "web-access"
            type   = "rule"
        }
      ~ position = 20 -> 25
    },
  ```

  The cost: `id` holds the whole resource, not its id string. Writing `id = orderpoc_rule_d.x.id` fails with a type error.

**Written order is a warning, not an error.** A list keeps the order it was written in, so the provider can check that items are written in position order. It warns and prints the expected order, but does not fail the plan, because failing would cost the plan its readability:
- Renumbering in place (`block_tor` 20 -> 25, line unchanged) is one element: `~ position = 20 -> 25`, with the item printed.
- Moving a line without changing its number is a clean `-`/`+` pair of that element.
- Moving a line *and* changing its number, which is what every reorder across a neighbour would be if written order were enforced, makes Terraform pair each removed element with the added one next to it. Moving `allow_admins` from the first line to the last (10 -> 50) rewrote all four elements in between, `~ name = "allow_admins" -> "block_tor"` and so on: option A's ripple, over the span of the move.

So the edit that reads best is renumbering in place. The file then lags the real order, with a warning, until someone moves the lines in a separate change, which makes no API call (`TestPolicyD_RenumberInPlace`).

## The plan

| Edit | Plan |
| --- | --- |
| Insert `block_pastebin` at 15 | `+ orderpoc_rule_d.block_pastebin`, and one new element `+ { id = { name = "block_pastebin", ... }, position = 15 }` in the policy |
| Reorder by renumbering in place | one element: `~ position = 20 -> 25`, with the item printed |
| Reorder by moving the line and its number | every element between the old and new spot rewritten |
| Tidy: move a line, number unchanged | a `-`/`+` pair of that element, no API call |
| Move into a section | one element leaves the policy's list, one joins the section's |
| Edit content | only the rule's own resource changes |

Unchanged elements are hidden, except one on each side of a change as context.

## API calls per edit

Writes only, from the call log:

| Edit | Calls |
| --- | --- |
| Insert a rule | `CreateRuleAt` at the bottom, then `PlaceRule` by its container |
| Reorder | `PlaceRule` |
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
| Items not written in position order | plan, as a warning |
| An item listed twice in one list | plan |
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
