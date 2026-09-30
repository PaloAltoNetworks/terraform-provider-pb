# Decision: Use a Set for rules and a List for sections

## The problem to solve
`pb_policy_positions` orders a policy. It has two kinds of nested block, `rule` and `section`, and both carry an explicit `priority` that must run `1..N` with no gaps.

The provider does not care which collection type they are. `Items()` flattens the blocks and sorts them by `priority` before anything is sent, so block order in the file is meaningless to the request. What the collection type decides is **how `terraform plan` renders a change**, because it decides how Terraform matches an old element to a new one:

- A **Set** element has no position. Its identity is a hash of the *whole block*, every attribute inside it.
- A **List** element's identity is its **index** — its position in the file.

`priority` lives inside the block, so for a Set, changing a priority changes the element's identity.

### How this looks
Moving a rule from priority 6 to 2, with `rule` as a Set. Same id on both sides:
```
      - rule {
          - id       = "0RL01M3GXK9EXDRX9SS7DT8Q04SX0" -> null
          - priority = 6 -> null
        }
      + rule {
          + id       = "0RL01M3GXK9EXDRX9SS7DT8Q04SX0"
          + priority = 2
        }
```
The same reorder with `section` as a List, done by editing the numbers in place:
```
      ~ section {
            id       = "0SR01M3GXKA6DTW0KX1Z6RBW5B3JN"
          ~ priority = 2 -> 3
        }
```
But done by moving the blocks instead of editing the numbers, the List reports the *id* changing at each index, which hides which section actually moved:
```
      ~ section {
          ~ id       = "0SR01M3GXKA6DTW0KX1Z6RBW5B3JN" -> "0SR01M3GXKAMRS5H1SBWBE0TVSSSX"
            # (1 unchanged attribute hidden)
        }
```
<br/>Neither type renders every edit well. The choice is per block type, and it follows from how each one is actually edited.

## The decision
Keep `rule` a `SetNestedBlock` and `section` a `ListNestedBlock`.

**Rules are reordered.** The natural way to do it is to move the block *and* fix the number, because a config is only readable while file order matches priority order. A Set is indifferent to where the block sits, and its remove/add pair keeps the id together with its old and new priority, so the diff still says which rule moved. A List would report ids changing at fixed indices, which says nothing useful.

**Sections have their contents changed.** Rules get added to and removed from a section far more often than a section is moved. A Set hashes the whole block, and a section block *contains* its nested rules — so changing one nested rule rehashes the section and renders the entire section, with every rule in it, as removed and re-added. A List matches it by index and shows the nested change in place. Sections are few and rarely reordered, so index matching costs little.

## What was rejected
**A `MapNestedAttribute` keyed by id.** This is the only shape where identity is the id itself, so both editing a number and moving a block would render correctly. It fails on a hard requirement: creating rules and ordering them in one `terraform apply`. A map key must be known at plan time, and an id referencing a rule created in the same run is not. Terraform does not error — it marks the **whole attribute** unknown:
```
  + resource "pb_policy_positions" "sign_in" {
      + rule        = (known after apply)
    }
```
That happens whenever *any* one key is unknown, so adding a single rule to an established policy would blank the entire ordering in the plan, and `ValidateConfig` could not check priorities on that run.

<br/>Measured, not assumed: a `MapNestedAttribute` was added to the resource in a throwaway worktree and planned against a rule being created in the same run. The output above is that plan, with the scratch attribute renamed to `rule` to match the design being described. Note Terraform raises no error for the unknown key — the model field has to be a `types.Map` to hold it at all, and a plain `map[string]T` fails with `"Received unknown value, however the target type cannot handle unknown values"`.

**Making both a List, or both a Set.** Each swaps one bad rendering for another. Both-List regresses sections on the edit they actually get. Both-Set does not fix the rule rendering that prompted the question in the first place.

## Prior art
`aws_wafv2_rule_group` and `aws_wafv2_web_acl` both declare `rule` as a `schema.TypeSet` containing a required `priority`, with no custom hash function — the same identity model. Verified against real AWS: swapping two priorities renders both rules as full block removals followed by two additions, carrying every nested `action`, `statement` and `visibility_config` with them. The ecosystem's reference implementation for ordered rules lives with this.

## What it costs
Reordering a rule reads as a removal and a re-creation. Nothing is destroyed — this resource does not own the rules, it only moves them — but the wording is alarming on a policy resource and is worth a note in the resource README.

Contiguous `1..N` makes it worse than it has to be: one move renumbers a whole run, so a single reorder can produce several remove/add pairs. Sparse priorities would avoid that, at the cost of inventing a client-side numbering the API does not store. That trade was considered and declined.
