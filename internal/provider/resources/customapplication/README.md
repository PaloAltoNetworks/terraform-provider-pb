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
| `resource.go` | the definition of the resource |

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
| `description` | absent | `""` (reads back `""`) | `null` | Optional+Computed with Default `""` in `schema.go`: omitted and `""` both send `""` and read back `""` |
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

Whether the API should allow clearing a category (setting it back to
"Uncategorized") is an open question with product. Until it is decided, the
plan-time error stays.

**`urls`: strict mode.** As in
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

So each url must be written in the stored form: a `*`, `http` or `https`
scheme, lowercase, no `www.`, no query string or fragment, no surrounding
whitespace. A url written any other way is rejected at plan time
(`urlStoredAsSent` in `validations.go`); see the list of blocked inputs below.
The rewriting is in cloud-apps `handlers/applications/custom_app_urls.go`
(`TransformCustomAppUrlToInternalRepresentation`), which lowercases and trims
before strict mode is consulted. The scheme and top-level-domain rejections are
left to the server, which fails the apply with its own error.

The `urls` description in the generated schema and the registry docs says the
same. It is written in `scripts/transforms/split_application_types.py`
(`URLS_DESCRIPTIONS`), one per application type, so change it there and
regenerate rather than editing the generated files.

**Two values are normalised by the API** (read from the cloud-apps handler, and
the category case confirmed on staging):

- `category` is matched against the catalog ignoring case and stored in the
  catalog's spelling (`analytics` is stored as `Analytics`). `categoryState` in
  `state.go` keeps the configured spelling when the two match ignoring case, so
  the apply does not fail with "inconsistent result after apply". Any other
  difference comes from the response.
- `description` is trimmed of surrounding whitespace before it is stored. A
  validator rejects leading or trailing whitespace at plan time
  (`validDescription` in `validations.go`), so the
  stored value always equals the configured one. `""` is not rewritten, so it is
  accepted, and it means the same as leaving `description` out.

**Inputs blocked at plan time.** The provider accepts only inputs the server
stores exactly as sent, and rejects the rest at plan time with an error naming
the form to write instead. A later phase can accept some of these with custom
types and semantic equality instead of rejecting them; this is the list to start
from.

| Attribute | Input | Server stores | Check |
| --- | --- | --- | --- |
| `description` | leading or trailing whitespace | trimmed | `validDescription` |
| `urls` | uppercase anywhere, path included | lowercased | `urlStoredAsSent` |
| `urls` | a `www.` host | host without `www.` | `urlStoredAsSent` |
| `urls` | a query string or fragment | url without them | `urlStoredAsSent` |
| `urls` | leading or trailing whitespace | trimmed | `urlStoredAsSent` |

`category = ""` is also caught at plan time (`stringvalidator.LengthAtLeast(1)`
in `schema.go`), since the server rejects it outright. So is a `urls` list with
fewer than 1 or more than 5000 entries: `split_application_types.py` sets those
bounds on the flattened list, because the spec's own bounds are dropped when
`urls` is flattened.

**Tags are not managed.** `tags`/`tagIDs` do not round-trip and are ignored in
`generator_config.yml`.
