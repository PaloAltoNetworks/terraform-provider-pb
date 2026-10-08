# `pb_security_rule`

TODO: one sentence on what this resource is.

| | |
| --- | --- |
| Endpoint | `/v1/policy/security/rules` |
| Resource | `pb_security_rule` |
| Data source | `pb_security_rule` (same endpoint, so it lives here) |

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
`resource_test.go` holds the acceptance tests and is in `package securityrule_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

TODO: the things the next reader will not guess. Write-only attributes,
server-recomputed values, fields that read back as `""`, anything the API does
differently here than elsewhere. Delete the heading if there is genuinely
nothing.

## What the API does, measured

Probed against staging, 2026-10-08. Rules created with a `tf-acc-test-` prefix
and deleted by id.

**Six attributes carry a spec `Default`, and the API honours the ones reachable
without extra required fields:** `allowedPrinters.allowSaveAsPdf` (true) and
`authenticationFactor.pinCode.minLength` (6) both came back as declared.

**Seven attributes are filled in by the API with no spec `Default` at all.**
Send the control without them and the response has them anyway:

| attribute | filled with |
| --- | --- |
| `authenticationFactor.pinCode.maxFailedAttempts` | `5` |
| `browserLock.idleTimeoutMinutes` | `0` |
| `sessionRefresh.maxSessionDuration` | `"7days"` |
| `sessionRefresh.onBrowserClosed` | `false` |
| `legacyPasswordManager.mfaRequired` | `true` |
| `legacyPasswordManager.mfaPromptFrequencyMinutes` | `5` |
| `enhancedTrackingProtection.excludeDomains` | `[]` |

All seven are already `Optional+Computed` in the generated schema, so none
needs a `core.Optional` override. Marking any of them plain Optional would
produce `inconsistent result after apply` on the first create.

**No boolean is dropped when false.** All eight reachable booleans round-trip
`true` and `false` unchanged, so there is no `falsebooleans.go` here — unlike
`pb_access_and_data_rule`, where nine of 37 were reported only when true.

**Cross-field rules found while probing**, all enforced by the handler:

- `browserSelfProtection.enforcement` is required when `action=enable`
- `dnsOverHttps.failureMode` is required when `action=enable`
- `flushBrowserData.trigger` is required when `action=enable`
- `legacyPasswordManager.disablePasswordExport` must **not** be set when
  `action=enable` — it only applies to `disable`
