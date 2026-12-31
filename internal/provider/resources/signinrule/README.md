# `prismabrowser_sign_in_rule`

A rule in the sign-in policy: who may sign in, from where, and what happens when
they do.

| | |
| --- | --- |
| Endpoint | `/v1/policy/sign-in/rules` |
| Resource | `prismabrowser_sign_in_rule` |
| Data source | `prismabrowser_sign_in_rule` (same endpoint, so it lives here) |
| Plural data source | `prismabrowser_sign_in_rules` — different endpoint, so it lives in `internal/provider/datasources/signinrules` |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the four HTTP calls, implementing `core.API` |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: planned model → request |
| `state.go` | `StateFromAPI`: response → state |
| `resource.go` | the `core.Definition` |
| `datasource.go` | the singular data source |

Tests: `schema_test.go`, `body_test.go` and `state_test.go` need no credentials;
`resource_test.go` holds the acceptance tests and is in `package signinrule_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this rule.

## What is specific to this resource

**No controls tree.** Unlike `security_rule` and `customization_rule` there is no
`controls`, and no policy profile. That is why this is the smallest of the four
rule families and the reference implementation for the framework.

**`action` is required.** On the other families it is optional.

**There is no `positioning`, `priority` or `section`.** Ordering lives in
`prismabrowser_policy_positions`, and all three are ignored in `generator_config.yml`.
`positioning` is the write side: the API accepts a placement directive on POST
and PUT and this resource deliberately does not send one, because two resources
writing position would be two owners for one value.

`priority` and `section` are the read side of that same value, and they are
ignored for a stronger reason than noise. The server recomputes both whenever a
rule moves, and a move can come from a `prismabrowser_policy_positions` change in the same
apply, with no ordering guarantee that this rule's plan is built after it. So
the resource can neither predict them nor own them. Pinning them to prior state
is what `ModifyPlan` used to do, and it is what TW-53777 removed: a pinned
`priority` came back `1 -> 35` the first time it was tried on `security_rule`.
`priority` was not trustworthy to read either — the by-id endpoint computes it
differently from the policy list and contradicts it (TW-53367).

Read the order from `prismabrowser_policy_positions`. The `prismabrowser_sign_in_rule` *data source*
still reports `priority` and `section`: it is read-only, so neither problem
applies.

`ImportIgnores` is therefore `nil`: the API returns every attribute it accepts.

**`description` reads back as `""` when unset.** `core.StringOrNull` normalises
it, or an unconfigured description plans a change to `""` on every run.
