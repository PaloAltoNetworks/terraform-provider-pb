# Option B: findings from the implementation

Option B splits a policy over three resource types (in `internal/optionb`):
- `orderpoc_rule_b`: one rule's content, with no placement.
- `orderpoc_section_b`: a section, and the order of its own rules.
- `orderpoc_policy_order_b`: one per policy, the order of the top level (top-level rules and sections).

Order lives in lists of labels: a container's map ties each label to an id, and `order` lists the labels. Everything here was measured with the provider against the mock API, using only today's API (no extensions). The tests in `internal/provider/policy_b_test.go` and `policy_b_more_test.go` assert the same behaviour.

## The plan

Inserting `block_pastebin` second at the top level is two named changes, one per touched resource:

```
  # orderpoc_policy_order_b.web will be updated in-place
  ~ resource "orderpoc_policy_order_b" "web" {
      ~ items    = {
          + "block_pastebin" = (known after apply)
            # (4 unchanged elements hidden)
        }
      ~ order    = [
            "allow_admins",
          + "block_pastebin",
            "block_tor",
            # (2 unchanged elements hidden)
        ]
    }

  # orderpoc_rule_b.block_pastebin will be created
  + resource "orderpoc_rule_b" "block_pastebin" { ... }
```

Moving `block_tor` into the `engineering` section shows the label leaving one container and joining another:

```
  # orderpoc_policy_order_b.web will be updated in-place
      ~ items = { - "block_tor" = "0RL7T25…" -> null }
      ~ order = [ "allow_admins", - "block_tor", "engineering", ... ]

  # orderpoc_section_b.engineering will be updated in-place
      ~ order = [ ..., "ssh_bastion", + "block_tor" ]
      ~ rules = { + "block_tor" = "0RL7T25…" }
```

Every other resource is unchanged and hidden. Compare option A, where the same insert rewrites every later item in a 74-line plan.

## API calls per edit (today's API)

Writes only, from the call log. A write the API rejected as concurrent changed nothing, so it is not counted here (see "Concurrent writes").

| Edit | Calls |
| --- | --- |
| Insert a rule at the top level | `CreateRule` (lands at the top), then `Move` (the top level places it) |
| Reorder at the top level | `Move` |
| Reorder inside a section | `Move` (only that section changes) |
| Move a rule into a section | `Move` (the section pulls it; the top level has nothing left to do) |
| Edit a rule's content | `UpdateRule` (only that rule changes) |
| Delete a section with its rules | `Move` (section empties itself), `DeleteSection`, then `DeleteRule` per rule: **one apply** |
| Delete a section, keep its rule | `Move` (out), `DeleteSection`, then `Move` (the top level places it): **one apply** |
| `terraform destroy` with a non-empty section | works, the policy ends empty |

**Reads per plan.** A no-op plan of the example costs 7 calls: one `ListPolicy` per container resource (2) and one `GetRule` per rule resource (5). Option A costs 6 for the same policy. Each container also reads the layout twice during an apply: once to compute its moves and once to verify them.

## What it took

- **Containers only pull, never push.** A container moves the rules it lists into itself, in order, and leaves anything else alone. If a section also pushed out the rules it stopped listing, two containers changing in one apply could undo each other: the losing section reads the layout, the winning section moves the rule in, then the loser's stale move pulls it back out. With pull-only, whoever now lists a rule moves it.

  The cost is that a rule dropped from every list stays where it was. The next plan then reports it as unlisted in that container.

- **A section empties itself before it is deleted.** A section references its rules, so Terraform destroys the section before them (measured). It then also destroys it before updating the top level, which dropped the reference (measured in Phase 0). The API refuses to delete a section that still has rules. So `orderpoc_section_b`'s `Delete` moves its remaining rules to the bottom of the top level in one batch, then deletes the now-empty section. This is the same idea as option A ordering its own calls, done inside one resource. It needs no API extension.

  The cost: one extra `Move` per section delete, and the released rules sit at the bottom of the top level until the top-level resource places them. If the apply fails in between, they stay there until the next apply puts them back.

  **Considered and not built:** failing the plan when a non-empty section is deleted. It is less code, but both delete cases would need two applies, and it would block `terraform destroy`.

- **Unlisted items fail the plan.** A container cannot delete a rule; its `orderpoc_rule_b` owns that. So a rule made in the UI in a container is reported, not removed. Each container has a computed `unlisted` attribute (id to name) that Read fills, and the plan fails naming every entry the configuration does not list:

  ```
  Error: the top level of policy "web" has items this configuration does not list

  These are in the top level of policy "web" but not in its members:
    "ui_rule" (0RL…)
  List them (import a rule into an orderpoc_rule_b first), or move or delete them in the UI.
  ```

  Adopting is `terraform import orderpoc_rule_b.ui_rule web/<id>`, then listing it. That is a config change, so option A's "adoption in place produces an empty plan" problem does not arise here.

  Known limitation: a rule a user moves in the UI from one container to another is unlisted in its new container, so the plan fails there. Moving it back in the UI, or changing the configuration, resolves it. The plan cannot quietly move it back, because the container that has it cannot tell whether another container wants it.

- **Retries are required.** Terraform applies independent resources in parallel. They all write to one policy, and the API rejects a write while another is in progress. Every write in `optionb` retries that rejection with jittered backoff.

  Without retries, six of the nine B tests fail even with no simulated delay. With a 30 ms simulated server delay, creating the example policy absorbed 15 rejections (`TestPolicyB_ConcurrentWrites`).

## A rule listed by two containers

This is checked by an experimental in-process claim registry (`claims.go`). Every container plan registers the known rule ids it lists, and a second container claiming the same id fails the plan:

```
Error: Rule listed by two containers
section "engineering" (0SR…) lists 0RL…, which the top level of policy "web" also lists.
```

`TestPolicyB_RuleInTwoContainersFailsPlan` covers it.

**The apply-time fallback does not catch it.** With the registry switched off, the same test applies: the section pulls the rule in, and the top level has no changes, so it never runs and never verifies. The next plan shows the top level wanting the rule back, and every later apply moves it from one container to the other. That is a perpetual diff with no error. The registry is therefore the only real defence.

Its limits:
- it sees only containers planned in the same run, so `-target` can hide a conflict;
- it cannot see ids unknown at plan, i.e. rules created in the same apply. Those are caught on the next plan, once the ids are known.

No in-tree pattern does this. A real API that rejected a second container claiming a rule would be more robust.

## Example

`examples/option-b/main.tf` holds the target policy, and `providers.tf` the provider setup. To see an insert, uncomment `block_pastebin` (the resource, plus its two lines in `orderpoc_policy_order_b.web`) and run `terraform plan`.
