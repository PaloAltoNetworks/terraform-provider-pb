# Option B: findings from the implementation

## Verdict: disqualified

Option B cannot guarantee, at plan time, that the configuration places every rule and section, and that guarantee is a requirement. This holds for both shapes tried here (B1 and B2), because it follows from what option B is: **containers list their members, and a rule does not say where it belongs.**

The checks that matter, and whether option B can make them fail at plan time without calling the API:

| Check | Option B | Why |
| --- | --- | --- |
| A list element of the wrong type (an id string instead of a resource) | yes | the schema: `element 0: object required, but have string` |
| An invalid id in a list (malformed, or a section inside a section) | yes, in principle | a check on the list itself. Not implemented: the option was disqualified first |
| A rule listed twice in one list | yes | a check on the list itself (B2 also catches a new rule written twice, by name) |
| A rule listed in two lists | yes, for existing rules | a conflict is *seen*: two claims for one item. Implemented for known ids only; B2's names would allow extending it to new rules |
| Two `orderpoc_policy_order_b` for one policy | yes, in principle | a conflict is *seen*. Not implemented: the option was disqualified first |
| A rule listed in no container | **no** | needs the absence of a claim |
| A section missing from the top-level list | **no** | needs the absence of a claim |
| A list element that is not a resource of this configuration | **no** | needs the absence of a declaration |

**Why the last three cannot work.** "Nothing lists this rule" can only be decided by something that sees every container at once. In option B no resource does: each is planned on its own. The only way to see them all is a record shared inside the provider process, filled as each resource plans. A measurement in a throwaway provider showed Terraform's calling pattern makes that record unreliable:
- `terraform plan` (and the plan step of `terraform apply`) plans **every** resource, in one provider process;
- the apply step then starts a **new** process and plans again **only the resources that change**, with no refresh;
- `terraform apply` of a saved plan runs only that apply step.

In the apply step, an unchanged section never records itself, so a rule that did change looks listed by nobody, and a valid apply would fail. A record that is missing entries can safely *miss* a conflict, which is why the "yes" checks work. It cannot safely conclude that something is *absent*. Guards that guess which step is running (for example "only check in a process that did refresh reads") leave gaps: `-refresh=false`, the first plan of a new configuration, saved plans.

**What it means for a user.** Those mistakes are caught on the *next* plan, not on the plan that contains them: through the `unlisted` attribute, a container fails the plan naming any live item it does not list. In between, the API has already applied the mistake.

For example, a new rule that no list mentions:
1. It is created at the top of the policy, the highest-priority place.
2. It is enforced there until a later plan reports it and someone fixes the configuration.
3. For an allow rule, that is a security gap.

**The other options do not have this problem, by construction:**
- **Option A** holds the whole policy in one resource, so there is nothing to forget to list.
- **Option C** reverses the reference: each rule names its own section and position, and each section is top-level by definition. A rule with no place, or in two places, cannot even be written. Option B's attempt to make the reference run the other way (each rule naming its container) would turn it into option C.

The rest of this document records what option B was and what was learned building it.

## What option B was

Option B splits a policy over three resource types (in `internal/optionb`):
- `orderpoc_rule_b`: one rule's content, with no placement.
- `orderpoc_section_b`: a section, and the order of its own rules.
- `orderpoc_policy_order_b`: one per policy, the order of the top level (top-level rules and sections).

Each container lists its members in one ordered list, written by passing the resources themselves:

```hcl
resource "orderpoc_section_b" "engineering" {
  policy = local.policy
  name   = "engineering"
  rules  = [orderpoc_rule_b.github, orderpoc_rule_b.ssh_bastion]
}

resource "orderpoc_policy_order_b" "web" {
  policy = local.policy
  items = [
    orderpoc_rule_b.allow_admins,
    orderpoc_rule_b.block_tor,
    orderpoc_section_b.engineering,
    orderpoc_rule_b.default_deny,
  ]
}
```

The attribute is typed `list(object({id = string, name = string}))`. Terraform drops every other attribute of a resource when it converts it to that type (measured), so `rules` and `items` hold only ids and names. The same list accepts rules, sections, and a literal `{ id = "0RL…", name = "ui_rule" }` for an item with no resource. This shape is called **B2**. The first implementation, **B1**, used a label map plus a separate `order` list; it is compared at the end.

Everything here was measured with the provider against the mock API, using only today's API (no extensions). The tests in `internal/provider/policy_b_test.go` and `policy_b_more_test.go` assert the same behaviour.

## The plan

Inserting `block_pastebin` second at the top level is one new element in one list, plus the new rule. The name is known at plan time even though the id is not:

```
  # orderpoc_policy_order_b.web will be updated in-place
  ~ resource "orderpoc_policy_order_b" "web" {
      ~ items    = [
            {
                id   = "0RL8CW8GBNNX4K9PNYKW4XYTX54D6"
                name = "allow_admins"
            },
          + {
              + id   = (known after apply)
              + name = "block_pastebin"
            },
            {
                id   = "0RLN8NSRZP0ZDZWZH705RV6ER0HWF"
                name = "block_tor"
            },
            # (2 unchanged elements hidden)
        ]
    }

  # orderpoc_rule_b.block_pastebin will be created
  + resource "orderpoc_rule_b" "block_pastebin" { ... }
```

Moving `block_tor` into the `engineering` section is one element leaving one list and joining another:

```
  # orderpoc_policy_order_b.web will be updated in-place
      ~ items = [
            ...
          - {
              - id   = "0RLN8NSRZP0ZDZWZH705RV6ER0HWF"
              - name = "block_tor"
            },
            ...
        ]

  # orderpoc_section_b.engineering will be updated in-place
      ~ rules = [
            ...
          + {
              + id   = "0RLN8NSRZP0ZDZWZH705RV6ER0HWF"
              + name = "block_tor"
            },
        ]
```

A reorder is a `-`/`+` pair of the moved element. Every other resource is unchanged and hidden. Compare option A, where the same insert rewrites every later item in a 74-line plan.

Renaming a rule also shows on its container (`~ name = "github" -> "github_cloud"` on the element), next to the rule's own diff. Only the rule is written; the container has nothing to move. A rename made in the UI shows the same way, and the next apply puts the name back.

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

  Adopting is `terraform import orderpoc_rule_b.ui_rule web/<id>`, then adding `orderpoc_rule_b.ui_rule` to the list. That is a config change, so option A's "adoption in place produces an empty plan" problem does not arise here.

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

- **Duplicates.** The schema checks that every element is an `{id, name}` object. Passing `orderpoc_rule_b.a.id` instead of `orderpoc_rule_b.a` fails the plan with `element 0: object required, but have string`. The provider rejects the same id listed twice. When an id is still unknown, it rejects the same name listed twice, since that is almost certainly one new rule written twice. A side effect: two *different* new rules that share a name cannot be listed in their first apply. Once they exist, the same list is accepted with a warning that the plan cannot tell them apart (`TestPolicyB_SharedName`).

## B1 versus B2

B1, committed first, listed members through labels:

```hcl
  items = {
    allow_admins = orderpoc_rule_b.allow_admins.id
    block_tor    = orderpoc_rule_b.block_tor.id
  }
  order = ["allow_admins", "block_tor"]
```

| | B1 (label map + `order`) | B2 (list of resources) |
| --- | --- | --- |
| An item is written | 3 times: resource, map entry, order entry | twice: resource, list entry |
| Keys to invent and keep in sync | a label per item, in two places | none |
| Insert, in config | a map entry and an order entry | one list element |
| Insert, in the plan | `+ "block_pastebin" = (known after apply)` and `+ "block_pastebin"` | `+ { id = (known after apply), name = "block_pastebin" }` |
| Plan reads by | your labels, always unique | rule names |
| Rename a rule | only the rule shows a change | the rule and its container's element |
| Checked by the schema | a map of strings, a list of strings | every element is `{id, name}` |
| Hand-written validation | every label in order is a key; every key is in order once; no duplicate label; no duplicate id | no duplicate id; no duplicate name while an id is unknown |
| Duplicates of new rules at plan time | not caught (ids unknown) | caught by name |
| Two different rules with one name | fine, labels differ | first apply fails, then a warning |
| Import | labels generated from names | nothing to generate |
| Everything else (claims, unlisted check, section delete, retries, pull-only moves, calls per edit) | same | same |

B2 is a net simplification in the code too: `importLabels`, `labelsByID`, `slug` and the map-versus-order validation are gone.

## Example

`examples/option-b/main.tf` holds the target policy, and `providers.tf` the provider setup. To see an insert, uncomment `block_pastebin` (the resource, plus its line in `orderpoc_policy_order_b.web`) and run `terraform plan`.
