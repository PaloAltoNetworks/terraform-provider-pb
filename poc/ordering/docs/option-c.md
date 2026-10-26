# Option C: findings from the implementation

Option C makes every rule and every section its own resource, each carrying its own position. There is no ordering resource. It is implemented in `internal/optionc`:
- `orderpoc_rule_c`: one rule, with `section_id` (unset means the top level) and `position`.
- `orderpoc_section_c`: one section, with `position` at the top level.

```hcl
resource "orderpoc_section_c" "engineering" {
  policy   = local.policy
  name     = "engineering"
  position = 30
}

resource "orderpoc_rule_c" "github" {
  policy     = local.policy
  name       = "github"
  action     = "allow"
  section_id = orderpoc_section_c.engineering.id
  position   = 10
}
```

Positions are whole numbers, lowest first, scoped to their container. Top-level rules and sections share one scale; each section's rules have their own. Gaps (10, 20, 30) are a convention, so an insert normally picks a free number and nothing else changes.

**C does not run on today's API.** It needs the mock API's `positions` extension: the server stores each item's position and keeps each container sorted by it. Without it the plan fails:

```
Error: Option C needs the positions extension
```

Everything here was measured with the provider against the mock API. The tests in `internal/provider/policy_c_test.go` and `internal/optionc/ties_test.go` assert the same behaviour.

## Every item has exactly one place, by construction

Option B was disqualified because it could not guarantee at plan time that every rule and section is listed somewhere (see `option-b.md`). In C that mistake cannot be written:
- A rule's place is its own `section_id` and `position`. A rule always has exactly one place: it cannot be left out, and it cannot be in two places.
- A section is always at the top level.

No cross-resource check is needed for any of this.

## The plan

Every edit touches exactly the resource being changed, and reads by resource name:

| Edit | Plan |
| --- | --- |
| Insert `block_pastebin` at 15 | `+ orderpoc_rule_c.block_pastebin` with `position = 15`; nothing else |
| Reorder | `~ position = 10 -> 25` on the moved rule |
| Swap two rules | `~ position = 10 -> 20` and `~ position = 20 -> 10` |
| Move into a section | `~ position = 20 -> 30` and `+ section_id = "0SR…"` on that rule |
| Edit content | `~ action = "allow" -> "block"` on that rule |

What the plan does not show is the resulting order. To know what runs before what, you collect numbers from many resources. That is what the order-printing tools of the next phase are for.

## API calls per edit (with the positions extension)

Writes only, from the call log:

| Edit | Calls |
| --- | --- |
| Insert a rule | `CreateRuleAt`, created directly at its position: **never live anywhere else** |
| Reorder | `PlaceRule` |
| Move into a section | `PlaceRule` |
| Edit content | `UpdateRule` |
| Swap two rules | a `PlaceRule` per rule, plus the ties, parks and retries described below |
| Delete a section with its rules | `DeleteRule` per rule, then `DeleteSection`: **one apply** |
| Delete a section, keep its rules | fails (see below); two applies, or one with the `release-section-rules` extension |
| `terraform destroy` | works: rules first, then sections |

**Reads per plan.** A no-op plan of the example costs 6 calls: one `GetRule` per rule (5) and one `ListPolicy` for the section, whose row carries its position. That is the same as option A and one fewer than option B.

## Ties

Two items with the same position in one container are a tie. There are three cases.

**Two items of the configuration: caught at plan time.** Every rule and section records its planned position in a record shared inside the provider process, and whichever plans second fails:

```
Error: Position already planned
rule "b" plans position 10 in the top level, which rule "a" also plans.
```

It compares *planned* positions, not live ones, so a swap is not a tie. It only ever acts on a collision it sees. In the apply step Terraform re-plans only the changed resources, in a fresh process, so entries can be missing there. A missing entry can only hide a tie, never invent one, which is why this check is safe where option B's absence checks were not.

One gap: a rule in a section created in the same apply has an unknown `section_id` at plan time, so its container is unknown. Ties among those rules are caught by the server on the first apply, and at plan time from then on.

**An item made outside Terraform: caught at apply.** Its position is not in the configuration, so plan time cannot see it, and checking against live positions would wrongly fail swaps. The server rejects the tie. The provider then waits for the position, in case the holder is moving away, and gives up naming it:

```
Error: Placing rule
position 25 in the top level is still held by "ui_rule" (0RL…) after 15 attempts:
it is a tie with an item that is not moving, for example one made outside Terraform.
```

The wait is about 4 seconds.

**Swaps and rotations: park and retry.** Terraform applies the two rules of a swap in parallel. Each target position is still held by the other, so with a strict server both would fail forever (measured: with parking switched off, the swap fails both ways). So on a tie, an item parks itself after the last position of its container. That frees its old position for whoever is moving into it, and it retries until its own target is free.

The call log of a swap shows exactly that: a rejected placement, a park, then success. The cost is that a parked item is briefly evaluated last in its container. A rotation of three works the same way.

## Deleting a section

A rule references its section through `section_id`, so it depends on it. Terraform therefore orders things the opposite way from option B:
- **Delete a section with its rules:** the rules are destroyed first, so the section is empty when its turn comes. One apply.
- **Delete a section and keep its rules:** Terraform destroys the section before it updates the rules that leave it (measured in Phase 0). At that point they are still inside, so the API refuses, and re-running the apply hits the same error, every time:

  ```
  Error: Section still holds rules
  ... Apply in two steps: first point the rules elsewhere (change their section_id) and apply,
  then remove the section. Or enable the API's release-section-rules extension ...
  ```

  The section cannot empty itself as it did in option B, because where a rule goes belongs to that rule.

  The fixes:
  - **Two applies:** move the rules out first, then delete the section.
  - **API extension:** with `release-section-rules`, the server moves the rules out when the section is deleted, and the rules' update then puts them at their configured positions. One apply.

## Items made outside Terraform

C manages only what it declares: a rule made in the UI is left alone and shows no drift (`TestPolicyC_UIItemIsIgnored`). That suits gradual adoption, but changes made in the UI are invisible unless they collide with a configured position. Changing a *managed* rule in the UI (its position, or moving it out of its section) is drift: the next plan shows it and the apply puts it back.

## Concurrent writes

Every rule and section write is a policy write, and Terraform applies them in parallel, so the same retry as in option B is needed. With a 30 ms simulated server delay, creating the example policy absorbed 8 to 10 rejections.

## Example

`examples/option-c/main.tf` holds the target policy, and `providers.tf` the provider setup with the `positions` extension. To see an insert, uncomment `block_pastebin` (position 15) and run `terraform plan`.
