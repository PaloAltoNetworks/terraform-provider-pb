# `pb_access_and_data_rule`

TODO: one sentence on what this resource is.

| | |
| --- | --- |
| Endpoint | `/v1/policy/access-and-data/rules` |
| Resource | `pb_access_and_data_rule` |
| Data source | `pb_access_and_data_rule` (same endpoint, so it lives here) |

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
`resource_test.go` holds the acceptance tests and is in `package accessanddatarule_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

TODO: the things the next reader will not guess. Write-only attributes,
server-recomputed values, fields that read back as `""`, anything the API does
differently here than elsewhere. Delete the heading if there is genuinely
nothing.
