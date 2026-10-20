# `pb_custom_application`

A custom application: a named set of url patterns that policy rules can target
as one application.

| | |
| --- | --- |
| Endpoint | `/v1/applications/type/custom` |
| Resource | `pb_custom_application` |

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
`resource_test.go` holds the acceptance tests and is in `package customapplication_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

Measured on staging (2026-10-20) with a throwaway `tf-acc-test-` app, created
and deleted by id. Update is a PATCH, so a field left out of the body keeps its
stored value.

| Attribute | Omitted on create reads back | Cleared by | Rejected | Provider does |
| --- | --- | --- | --- | --- |
| `description` | absent | `""` (reads back `""`) | `null` | plain Optional; `body.go` sends `""` for null, `state.go` folds `""` to null |
| `classification` | `"Unclassified"` | `"Unclassified"` (drops the tag) | `null`, `""` | Default `"Unclassified"` in `schema.go` |
| `category` | `"Uncategorized"` | cannot be cleared | `"Uncategorized"`, `""`, `null` | Optional+Computed, pinned with UseStateForUnknown; removing a set category is a plan-time error |

**`category` cannot be cleared.** The server assigns `"Uncategorized"` when
category is omitted on create, but rejects that same value on write
(`unrecognized category: Uncategorized`): accepted values come from the catalog
(`GET /v1/applications/categories`, 59 entries on staging), which does not list
it. So `ModifyPlan` rejects removing `category` from the configuration when the
application has a real category (`validateCategoryRemoval` in `plan.go`),
instead of planning no change and keeping it silently. The error names the
current value and points at `terraform apply -replace`. An application that
never had one reads back `"Uncategorized"`, and leaving category unset on it is
fine. Setting `category = "Uncategorized"` counts as a removal too: `body.go`
never sends that value (the API rejects it on write), so it could not take
effect.

**`urls` are stored verbatim.** As in `pb_access_and_data_rule`, the schema is a
list of strings and `body.go` sends every url with `strict_mode: true`, so the
read returns exactly what was written. Write the full pattern
(`*://example.com/*`); unlike the dashboard, nothing is normalised.

**Two values are normalised by the API** (read from the cloud-apps handler, and
the category case confirmed on staging):

- `category` is matched against the catalog ignoring case and stored in the
  catalog's spelling (`analytics` is stored as `Analytics`). `categoryState` in
  `state.go` keeps the configured spelling when the two match ignoring case, so
  the apply does not fail with "inconsistent result after apply". Any other
  difference comes from the response.
- `description` is trimmed of surrounding whitespace before it is stored. A
  validator rejects leading or trailing whitespace at plan time (step 7), so the
  stored value always equals the configured one.

**Tags are not managed.** `tags`/`tagIDs` do not round-trip and are ignored in
`generator_config.yml`.
