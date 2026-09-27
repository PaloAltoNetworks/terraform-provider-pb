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

**There is no `positioning`.** Ordering lives in `pb_policy_positions`, so it is
ignored in `generator_config.yml` and never reaches the schema. The API still
accepts a placement directive on POST and PUT; this resource deliberately does
not send one. Two resources writing position would be two owners for one value.

`ImportIgnores` is therefore `nil`: the API returns every attribute it accepts.

**`priority` is server-assigned and recomputed on every move.** It must not get
`UseStateForUnknown`: pinning it plans a stale value that the apply contradicts.
It came back `1 -> 35` the first time that was tried on `security_rule`.

It is also not to be trusted — the by-id endpoint computes it differently from
the policy list and returns a value that contradicts it (TW-53367). Read the
order from `pb_policy_positions`.

**`description` reads back as `""` when unset.** `core.StringOrNull` normalises
it, or an unconfigured description plans a change to `""` on every run.
