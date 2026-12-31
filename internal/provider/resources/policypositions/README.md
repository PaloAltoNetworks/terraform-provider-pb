# prismabrowser_policy_positions

Owns the order of the **top level** of one policy: its standalone rules and its
sections. One resource per policy. The rules inside a section are ordered by that
section's resource (`prismabrowser_sign_in_section` and its three siblings).

```hcl
import {
  to = prismabrowser_policy_positions.sign_in
  id = "sign-in"
}

resource "prismabrowser_policy_positions" "sign_in" {
  policy_type = "sign-in"
  items = [
    { type = "rule", id = prismabrowser_sign_in_rule.deny_contractors.id, name = prismabrowser_sign_in_rule.deny_contractors.name },
    { type = "section", id = prismabrowser_sign_in_section.corp.id, name = prismabrowser_sign_in_section.corp.name },
  ]
}
```

## Import only, never create

The policy always exists, exactly once per type, so there is nothing to create.
`ModifyPlan` rejects a create at plan time, and `Create` returns the same error in
case it is ever reached. Allowing it would delete every live item the config
leaves out on the first apply, while the plan shows only `+ items = [...]`,
because those items are not in state yet. After an import they are, so each one
the config leaves out shows as `- { ... }` before anything is deleted.

One resource per policy type, and the provider cannot enforce it: each resource is
planned without seeing the others, and Terraform accepts two `import` blocks with
the same `id` (measured: `2 to import`). Two resources for one policy delete each
other's rules on every apply.

## How apply works

1. List the live policy (`GET /v1/policy/<type>`).
2. Delete every section that is not in `items`, without `deleteRules`, so the API
   moves its rules to the top level. List the policy again, then delete every
   standalone rule that is not in `items`. A rule listed in `items` that was inside
   a deleted section survives this way; `deleteRules=true` would delete it with the
   section.
3. Send `PUT /v1/policy/<type>/positions`. That endpoint takes the **whole**
   policy, so `BodyFromPlan` fills each section with its live rules and puts the
   baseline rule last. A rule listed in `items` is sent at the top level even if
   it is still live inside a section, which is how a rule moves out of one.
4. Skip the PUT when `Converged` says the live policy is already in that order.

## Things worth knowing

**Out-of-band items go last in state.** `StateFromAPI` keeps the live order for
ids it already holds and appends the rest. Terraform matches list elements by
index, so keeping an out-of-band rule at its live position (the API puts a new
rule at position 1) would render every later element as `~ id` / `~ name` and
the last one as removed. Appended, the plan shows a single `- { ... }`. After an
import nothing is held yet, so everything keeps its live order.

**`name` is a label, and Required.** It is never sent and never overwritten from
the API for an item already listed. A Computed name resolved by a plan modifier
was tried and fails: when the rule is renamed in the same apply, Terraform reruns
the modifier after the rename and reports `Provider produced inconsistent final
plan`. Referencing `prismabrowser_x_rule.y.name` gives the real name, including during a
rename.

**Reference the rules and sections.** The reference is what makes Terraform
create and destroy them before this resource applies. Measured: removing a rule
resource and its entry together destroys the rule first, then updates the order.

**Known limitation: keep the rule resources and `items` in sync.** Leaving a rule
out of `items` while its `prismabrowser_x_rule` resource still exists makes this resource
delete it, the rule resource recreate it, and so on, on every apply.

**Concurrent positions writes race** (TW-57048): the API has no lock per tenant
and policy type, and the section resources write the same order.

**Delete is a no-op.** Removing the resource stops Terraform managing the order.

**A plan does not show where a change is.** For a list of objects Terraform
prints the changed elements and then one `# (N unchanged elements hidden)` line,
whatever their positions.

Tests: `schema_test.go`, `body_test.go` and `state_test.go` need no credentials.
`resource_test.go` holds the acceptance tests. They delete everything in the
sign-in policy they do not list, so run them only against a tenant nobody else
uses, and not alongside another package's sign-in tests.
