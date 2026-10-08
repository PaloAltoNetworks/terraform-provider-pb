# `pb_sign_in_section`

A named container that groups sign-in rules in the policy. It has one settable
attribute, `name` — `id` and `priority` are server-assigned.

| | |
| --- | --- |
| Endpoint | `/v1/policy/sign-in/sections` |
| Resource | `pb_sign_in_section` |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the four HTTP calls, implementing `core.API` |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: planned model → request |
| `state.go` | `StateFromAPI`: response → state |
| `resource.go` | the `core.Definition` |

## Things worth knowing

**Update is a PATCH, not a PUT.** The API offers both; `generator_config.yml`
points update at PATCH, so an omitted field keeps its current value rather than
being reset. `SectionPatchRequest` is `additionalProperties: false`, so sending
`id` is a 400 rather than a field the API ignores.

**`positioning` is ignored in `generator_config.yml`.** The API accepts a
placement directive on both create and update, and this resource deliberately
does not send one — ordering belongs to `pb_policy_positions`, and two resources
writing position is two owners for one value. A new section is created at the top
of the policy and moved from there. `schema_test.go` fails if the attribute ever
comes back.

**`configurationVersion` is ignored too.** It is a query parameter on the GET,
and `tfplugingen-openapi` turns query parameters into attributes — see
`KNOWN_ISSUES.md` #11.

**`priority` is ignored too, for the same reason as `positioning`.** It is the
number that directive produces. `pb_policy_positions` can move a section at any
time, and this resource is not part of that apply — so a priority held here goes
stale silently, corrects itself on the next refresh, and never shows as drift. A
reference to it would read a wrong number with nothing saying so. It also cannot
be pinned with `UseStateForUnknown`, so keeping it would render
`(known after apply)` on every plan that touches the section. Anyone managing
order already declares `priority` on `pb_policy_positions`, where it is Required.

**There is no `ModifyPlan`.** Nothing to pin — `name` is Required, `id` is
Computed and handled by `UseStateForUnknown`.

**Renaming must not replace.** A replaced section loses its place in the policy
and takes its rules with it. `TestAccSignInSection_CRUD` asserts the update step
is an update.

Tests: `schema_test.go`, `body_test.go` and `state_test.go` need no credentials;
`resource_test.go` holds the acceptance tests and is in `package signinsection_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

TODO: the things the next reader will not guess. Write-only attributes,
server-recomputed values, fields that read back as `""`, anything the API does
differently here than elsewhere. Delete the heading if there is genuinely
nothing.
