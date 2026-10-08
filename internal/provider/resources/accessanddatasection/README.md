# `pb_access_and_data_section`

A named container for grouping access-and-data rules. `name` is the only
settable attribute; `id` and `priority` are server-assigned.

| | |
| --- | --- |
| Endpoint | `/v1/policy/access-and-data/sections` |
| Resource | `pb_access_and_data_section` |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the four HTTP calls, implementing `core.API` |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: planned model → request |
| `state.go` | `StateFromAPI`: response → state |
| `resource.go` | the `core.Definition` |

Tests: `schema_test.go`, `body_test.go` and `state_test.go` need no credentials;
`resource_test.go` holds the acceptance tests and is in `package accessanddatasection_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

**It is `pb_sign_in_section` with a different endpoint.** All four policy
families share `$ref`-identical section schemas, so everything below is true of
both. If you change one, check the other.

**Update is a PATCH, not a PUT.** The API offers both; `generator_config.yml`
points update at PATCH, so an omitted field keeps its current value rather than
being reset. `SectionPatchRequest` is `additionalProperties: false`, so sending
`id` or `priority` is a 400 rather than a field the API ignores.

**`positioning` is ignored in `generator_config.yml`.** The API accepts a
placement directive on both create and update, and this resource deliberately
does not send one — ordering belongs to `pb_policy_positions`, and two resources
writing position is two owners for one value. A new section is created at the top
of the policy and moved from there. `schema_test.go` fails if the attribute ever
comes back.

**`configurationVersion` is ignored too.** It is a query parameter on the GET,
and `tfplugingen-openapi` turns query parameters into attributes — see
it is a query parameter the generator turns into an attribute.

**`priority` is Computed only, and must stay that way.** The server reassigns it
whenever anything above the section moves, so a `UseStateForUnknown` on it would
plan a stale number the apply then contradicts. It showing as
`(known after apply)` on a rename is correct: the provider genuinely does not
know it.

**There is no `ModifyPlan`.** Nothing to pin — `name` is Required, `id` is
Computed and handled by `UseStateForUnknown`, and `priority` must not be pinned.

**Renaming must not replace.** A replaced section loses its place in the policy
and takes its rules with it. `TestAccAccessAndDataSection_CRUD` asserts the
update step is an update.

**The recorded response in `state_test.go` is shaped from the spec, not captured
from a tenant.** Replace it with a real GET once the acceptance tests have run.
