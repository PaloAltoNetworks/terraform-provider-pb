# Option A: findings from the implementation

`orderpoc_policy_a` (in `internal/optiona`) owns a whole policy. Each `item` block holds one `rule` or one `section`, and the policy evaluates them in the order they are written. Everything here was measured with the provider against the mock API. The tests in `internal/provider/policy_a_test.go` assert the same behaviour.

## What it took

- **Identity by name.** The `item` list is matched by index, so the framework cannot tell that the rule now at index 3 is the rule that was at index 2. `ModifyPlan` matches every planned rule and section to its state entry by `name` and copies the id across. Kept items therefore keep their id, and only new ones show `(known after apply)`. Names must be unique within the policy, which `ValidateConfig` checks.
- **Rename is replace.** Because the name is the identity, renaming a rule deletes it and creates a new one with a new id. Avoiding that would need a separate user-chosen `key` attribute on every rule.
- **A schema workaround.** The framework enforces `Required` inside a `SingleNestedBlock` even when the block is absent. `item { section {...} }` then fails with "missing rule.name". The `rule` block directly under `item` therefore declares its attributes optional, and `ValidateConfig` checks presence instead. The error a user sees is the same.
- **Authoritative over the whole policy.** `Read` puts every live item in state, so a rule made in the UI and not declared simply shows in the next plan as a removal, and the apply deletes it. This is the usual Terraform pattern for a resource that owns a whole collection (inline `ingress` rules on `aws_security_group`, `google_project_iam_policy`). There is no private state and no extra attribute. Declaring the rule instead adopts it by name, keeping the id the UI gave it, whether or not it already sits in the declared spot.

  The risk is a reviewer missing the removal. In A's plan, a removal in the middle ripples through every later item just as an insert does, so it can be easy to miss.

  **Deferred, to consider later:** failing the plan on undeclared items instead of deleting them. That needs the resource to remember which ids it manages. The first attempt kept them in private state, which broke adopting an item that already sits in its declared spot: the plan is empty, so the record never updates. Making it work needs an extra computed attribute whose only job is to force a diff, or another way to record adoption. For now A uses the conventional behaviour. Revisit this if a UI-made rule being deleted by a plan a reviewer approved without noticing proves too risky.

## API calls per edit (today's API, no extensions)

Taken from the call log, writes only:

| Edit | Calls |
| --- | --- |
| Insert a rule in the middle | `CreateRule` once, placed directly after its predecessor |
| Reorder two rules | `Move` once (one atomic batch) |
| Move a rule into a section | `Move` once |
| Edit a rule's content | `UpdateRule` once |
| Delete a section, keep its rule | `Move` (rule out), then `DeleteSection`: **one apply** |
| Delete a section with its rules | `DeleteRule` per rule, then `DeleteSection`: **one apply** |
| Delete a section, keeping one of its rules and deleting another | `DeleteRule`, `Move`, `DeleteSection`: **one apply** |
| Destroy the resource while a section still has rules | rules first, then sections: **one apply** |
| No change | none |

The API refuses to delete a section that still holds rules, and none of the above hits that, with no API extension. Because A is one resource, it chooses the order of its own calls: rules are deleted or moved out before their section is deleted. Option B cannot do that across resources, because Terraform orders them, so B handles it inside the section resource's `Delete` (see the plan). `TestPolicyA_DeletingSections` covers every row above.

With the `replace-policy` extension, every edit is a single `ReplacePolicy` call, which makes the whole change atomic.

The core path is several calls, so a failure part-way leaves the policy part-applied. The call order is chosen to keep any intermediate state harmless:
1. remove rules;
2. create new sections, empty;
3. update content;
4. one move batch for existing items;
5. create new rules directly in place;
6. delete sections, now empty.

A new rule is never live anywhere other than its final spot.

## Reading the policy

The real API has no call returning a policy as a tree. `GetSecurityPolicy` returns flat rows in evaluation order, paged at most 1000 per page, each rule carrying a reference to its section. Its rule rows are summaries with no controls. The mock matches that: `ListPolicy` returns the same flat, paged rows, and a rule's action, standing in for its controls, is only in `GetRule`.

So the provider reads in three steps (`internal/policytree`, shared with the other options):
1. page through `ListPolicy`;
2. `GetRule` every rule for its content;
3. rebuild the tree from the rows.

What that costs, measured on the example policy:

| When | Calls |
| --- | --- |
| Refresh (every `plan`) | one `ListPolicy` per 1000 rows, plus one `GetRule` per rule: 1 + 5 for the example |
| Apply, core path | a full read before, a listing-only read before the moves, a full read after |

The `GetRule` per rule is the main cost. A policy of 300 rules costs about 300 calls on every plan. A listing that included rule content, or a batch read, would remove it.

Pages are separate reads, so a write landing between two of them can show a row twice or skip one. A rule can also move or be deleted between being listed and being fetched. The reader checks for all four cases: a repeated id, fewer rows than the first page's total, a rule fetched in a different section than it was listed in, and a rule gone by the time it is fetched. When it sees one it starts over, up to three times, and then fails the plan with "policy kept changing while it was being read". An insert and a delete that cancel each other out between two pages leave the row count unchanged, and are not detected.

`page_size_cap` on the provider makes the mock return fewer rows per page, so a small policy spans several pages. `TestPolicyA_ReadsAcrossPages` runs a lifecycle and an import at two rows per page.

One known gap in the mock: its sections have a `description`, which real sections do not.

## The plan

The insert diff ripples, as Phase 0 predicted. Adding `block_pastebin` second in the six-item target policy produces a 74-line plan, with 49 changed lines. Every item after the insert renders as rewritten, and ids visibly shift between indexes:

```
~ item {
    ~ rule {
        ~ id   = "0RLDYTZZG0DRCJ8DHJTRGFQ6K76NP" -> (known after apply)
        ~ name = "block_tor" -> "block_pastebin"
      }
  }
~ item {
    + rule {
        + id     = "0RLDYTZZG0DRCJ8DHJTRGFQ6K76NP"
        + name   = "block_tor"
      }
    - section {
        - id   = "0SRC622HGTXJJFV5CP54J6EPNVRT2" -> null
        - name = "engineering" -> null
        ...
```

What actually happens on apply is one `CreateRule`. The plan overstates the change: it shows an index-by-index diff, not the operation.

A no-op plan is clean (`No changes`). A reorder made in the UI shows as an update, and the next apply puts the order back.

## Example

`examples/option-a/main.tf` holds the target policy, and `providers.tf` the provider setup. Uncomment the `block_pastebin` item and run `terraform plan` to see the insert.
