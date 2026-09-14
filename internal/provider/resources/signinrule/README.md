# `pb_sign_in_rule`

A rule in the sign-in policy: who may sign in, from where, and what happens when
they do.

| | |
| --- | --- |
| Endpoint | `/v1/policy/sign-in/rules` |
| Resource | `pb_sign_in_rule` |
| Data source | `pb_sign_in_rule` (same endpoint, so it lives here) |
| Plural data source | `pb_sign_in_rules` — different endpoint, so it lives in `internal/provider/datasources/signinrules` |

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

**`positioning` is write-only.** The API accepts it on POST and PUT and never
returns it. Three consequences, all load-bearing:

- `schema.go` strips `Computed` from the whole subtree (`core.OptionalTree`).
  Left Optional+Computed, an unset `positioning` stays unknown after apply and
  Terraform rejects the result.
- `state.go` never assigns it, so it survives by being folded in from the plan.
- `resource.go` lists it in `ImportIgnores`: an import has no plan to fold into.

**`priority` is server-assigned and recomputed on every move.** It must not get
`UseStateForUnknown`: pinning it plans a stale value that the apply contradicts.
It came back `1 -> 35` the first time that was tried on `security_rule`.

**`description` reads back as `""` when unset.** `core.StringOrNull` normalises
it, or an unconfigured description plans a change to `""` on every run.
