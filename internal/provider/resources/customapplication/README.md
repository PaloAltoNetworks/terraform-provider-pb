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

**`urls`: strict mode, and what it does not prevent.** As in
`pb_access_and_data_rule`, the schema is a list of strings and `body.go` sends
every url with `strict_mode: true`. `strict_mode: false` is not supported: with
it the server completes a partial url (`example.com` is stored as
`*://example.com/*`), so state could never match the configuration.

Strict mode stops that completion, but not the rest of the server's rewriting.
Measured on staging (2026-10-20), each url sent with `strict_mode: true`:

| Sent | Read back |
| --- | --- |
| `*://example.com/*`, `*://*.example.com/*`, `*://sub.example.co.uk/*`, `https://example.com`, `https://example.com:8443/*`, `http://10.0.0.1/*` | unchanged |
| `*://Example.COM/*` | `*://example.com/*` (whole url lowercased) |
| `https://example.com/Path/*` | `https://example.com/path/*` (path lowercased too) |
| `*://www.example.com/*` | `*://example.com/*` (`www.` dropped) |
| `https://example.com/path?q=1`, `https://example.com/path#frag` | `https://example.com/path` (query and fragment dropped) |
| `" *://example.com/* "` | `*://example.com/*` (trimmed) |
| `example.com` | rejected: `missing protocol` |
| `ftp://example.com/*` | rejected: `unsupported protocol: ftp` |
| `https://intranet/*` | rejected: `missing top level domain` |

So write each url in the stored form: a `*`, `http` or `https` scheme,
lowercase, no `www.`, no query string or fragment, no surrounding whitespace.
A url written any other way is stored rewritten, and the apply fails with
"Provider produced inconsistent result after apply". The rewriting is in
cloud-apps `handlers/applications/custom_app_urls.go`
(`TransformCustomAppUrlToInternalRepresentation`), which lowercases and trims
before strict mode is consulted.

**Known problem: the generated `urls` description is wrong.** It says urls are
"stored exactly as written" with "no normalization". That text comes from
`scripts/transforms/split_application_types.py` (copied from
`flatten_saas_urls.py`), so it reaches the generated schema and the registry
docs. It needs correcting at the transform, and the stored-form rules above
should replace it.

**Two values are normalised by the API** (read from the cloud-apps handler, and
the category case confirmed on staging):

- `category` is matched against the catalog ignoring case and stored in the
  catalog's spelling (`analytics` is stored as `Analytics`). `categoryState` in
  `state.go` keeps the configured spelling when the two match ignoring case, so
  the apply does not fail with "inconsistent result after apply". Any other
  difference comes from the response.
- `description` is trimmed of surrounding whitespace before it is stored. A
  validator rejects leading or trailing whitespace at plan time
  (`noSurroundingWhitespace` in `validations.go`), so the
  stored value always equals the configured one.

**Tags are not managed.** `tags`/`tagIDs` do not round-trip and are ignored in
`generator_config.yml`.
