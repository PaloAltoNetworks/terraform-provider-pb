# `prismabrowser_custom_application`

A custom application: a named set of url patterns that policy rules can target
as one application.

| | |
| --- | --- |
| Endpoint | `/v1/applications/type/custom` |
| Resource | `prismabrowser_custom_application` |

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
| `category` | `null` | `null` | `""` | plain Optional; `body.go` always sends it, so removing it sends `null` |
| `icon_id` | `null` (`""` after an icon is removed) | not on PATCH | — | plain Optional with RequiresReplace, sent on create only; `""` reads as null |

**`category` and `icon_id`** were re-measured on staging on 2026-12-02. A
`PATCH {"category": null}` clears the category, and an application without one
reads back `null` (it used to read back `"Uncategorized"`, which the API
rejected on write). `iconId` is accepted on create only: the PATCH body has no
such field, and the public API has no icon upload, so the id comes from the
management console.

**`urls`: strict mode.** As in
`prismabrowser_access_and_data_rule`, the schema is a list of strings and `body.go` sends
every url with `strict_mode: true`. `strict_mode: false` is not supported: with
it the server completes a partial url (`example.com` is stored as
`*://example.com/*`), so state could never match the configuration.

Strict mode stops that completion, and it also makes the server reject a url
that is not normalized. Measured on staging (2026-10-20, re-measured on
2026-12-03: before that, the server rewrote such a url instead of rejecting it),
each url sent with `strict_mode: true`:

| Sent | Result |
| --- | --- |
| `*://example.com/*`, `*://*.example.com/*`, `*://sub.example.co.uk/*`, `https://example.com`, `https://example.com:8443/*`, `http://10.0.0.1/*` | unchanged |
| `https://example.com/MyApp/*`, `https://app.example.com/*#/settings`, `https://app.example.com/*#a\|b` | unchanged (the path and the fragment are kept as sent) |
| `*://Example.COM/*` | rejected: `the normalized form is "*://example.com/*": the host must be lowercase` |
| `HTTPS://example.com/*` | not probed; the plan-time check expects the scheme lowercase as well |
| `*://www.example.com/*` | rejected: `the normalized form is "*://example.com/*": remove the leading "www."` |
| `https://example.com/path?q=1` | rejected: `the normalized form is "https://example.com/path": query strings (?...) are not supported` |
| `https://app.example.com/*#/page?x=1` | rejected: `the normalized form is "https://app.example.com/*#/page\?x=1"`. A `?`, `+`, `(`, `)`, `:`, `{`, `}` or `\` in a fragment must be escaped with `\` |
| `" *://example.com/* "` | rejected: `the normalized form is "*://example.com/*": remove the leading and trailing whitespace` |
| `example.com` | rejected: `missing protocol` |
| `ftp://example.com/*` | rejected: `unsupported protocol: ftp` |
| `https://intranet/*` | rejected: `missing top level domain` |

So each url must be written in its normalized form: a `*`, `http` or `https`
scheme, a lowercase scheme and host, no `www.`, no query string, no surrounding
whitespace. A url written any other way is rejected at plan time
(`urlStoredAsSent` in `validations.go`); see the list of blocked inputs below.
The normalization is in cloud-apps `handlers/applications/custom_app_urls.go`
(`TransformCustomAppUrlToInternalRepresentation`). `storedURL` keeps the path
and the fragment as sent and does not predict the fragment's escaping: a
fragment the server would escape fails the apply with its own error, which names
the escaped form. The scheme and top-level-domain rejections are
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
accepts and stores exactly as sent, and rejects the rest at plan time with an
error naming the form to write instead. A later phase can accept some of these with custom
types and semantic equality instead of rejecting them; this is the list to start
from.

| Attribute | Input | Server | Check |
| --- | --- | --- | --- |
| `description` | leading or trailing whitespace | trimmed | `validDescription` |
| `urls` | an uppercase scheme or host | rejects it (strict mode) | `urlStoredAsSent` |
| `urls` | a `www.` host | rejects it (strict mode) | `urlStoredAsSent` |
| `urls` | a query string | rejects it (strict mode) | `urlStoredAsSent` |
| `urls` | leading or trailing whitespace | rejects it (strict mode) | `urlStoredAsSent` |

`category = ""` is also caught at plan time (`stringvalidator.LengthAtLeast(1)`
in `schema.go`), since the server rejects it outright. So is a `urls` list with
fewer than 1 or more than 5000 entries: `split_application_types.py` sets those
bounds on the flattened list, because the spec's own bounds are dropped when
`urls` is flattened.

**Tags are not managed.** `tags`/`tagIDs` do not round-trip and are ignored in
`generator_config.yml`.
