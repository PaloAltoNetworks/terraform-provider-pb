# `prismabrowser_security_rule`

TODO: one sentence on what this resource is.

| | |
| --- | --- |
| Endpoint | `/v1/policy/security/rules` |
| Resource | `prismabrowser_security_rule` |
| Data source | `prismabrowser_security_rule` (same endpoint, so it lives here) |

## Files

| File | Contents |
| --- | --- |
| `types.go` | `Body` (request) and `Response` (GET) |
| `client.go` | the HTTP calls; writes and dry runs go through `shared.RuleWriter` |
| `schema.go` | generated schema plus overrides |
| `body.go` | `BodyFromPlan`: model (plan, configuration or prior state) → request |
| `state.go` | `StateFromAPI`: response → state |
| `resource.go` | the `core.Definition` |
| `datasource.go` | the singular data source |

Tests: `schema_test.go`, `body_test.go`, `state_test.go`, `modifyplan_test.go`, `read_test.go` and
`resolved_test.go` need no credentials; `resource_test.go` and `dryrun_test.go` hold the acceptance
tests and are in `package securityrule_test`.

The general guide to adding a resource or an attribute is in the repository's
`CONTRIBUTING.md`. What follows is only what is specific to this one.

## What is specific to this resource

### Planning from the server's dry run

Every plan is resolved by the server, the same way as `prismabrowser_access_and_data_rule`: see the section of the
same name in `../accessanddatarule/README.md` for the mechanics (plan, unknown configuration, apply,
refresh, import, errors). The sequencing is `shared.DryRunRule` and the writes are `shared.RuleWriter`;
this package supplies only `BodyFromPlan`, `StateFromAPI` and its dry-run calls.

What differs here:

- **No `toGetShape`.** On staging (2026-11-26) the dry-run response, the write response and the GET were
  identical for every rule probed, apart from `metadata` and `priority`, which are not modelled. Scope
  is already resolved (TW-57458), so `ResolveEchoedScope` is not called. `resolved_test.go` holds the
  captured bodies and fails if a dry run stops converting to the same state as its GET; that is when a
  gap method is needed.
- **No schema defaults.** `security_rule` is in `RESOLVED_BY_DRY_RUN`. Five of the six spec defaults are
  values the server fills in anyway, now planned from the dry run. One differs: an omitted
  `identity_provider.incognito` is `false` on the server, where the schema default said `true`.
- **`trusted_certificate_authorities.mode`** is required by the server whenever the control is present
  (its spec pairs `required` with a default the server never applies). With no schema default, a block
  without `mode` fails at `terraform plan` with the server's `mode (field required)`.
- **No pinning.** `scope` used to be pinned to the prior state when left out; now a removed `scope` resets
  to "any". `description` is plain Optional: removing it plans null.
- **`description = ""` is rejected at plan.** The GET returns `""` for both an unset description and `""`,
  and state maps `""` to null, so `""` could never apply (TW-61036).
- **An update keeps omitted values inside some controls.** For 14 controls (`browser_lock`,
  `authentication_factor`, `dns_over_https` and others whose cloud-apps `ToDBO` starts from the stored
  control), a PUT that leaves a value out keeps the stored one while the control's action is unchanged.
  Removing `idle_timeout_minutes = 15` therefore plans no change to it; the dry run says so, so plan and
  apply agree. Setting the value explicitly is the only way to change it.

`ConcurrentNumberOfDevicesControl.MarshalJSON` (sends an unset per-type limit as `null` under
`byDeviceType`) shapes the request, not the response.

## What the API does, measured

Probed against staging, 2026-10-08. Rules created with a `tf-acc-test-` prefix
and deleted by id.

**Six attributes carry a spec `Default`, and the API honours the ones reachable
without extra required fields:** `allowedPrinters.allowSaveAsPdf` (true) and
`authenticationFactor.pinCode.minLength` (6) both came back as declared. None of
them is a schema default any more (see "Planning from the server's dry run").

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
`prismabrowser_access_and_data_rule`, where nine of 37 were reported only when true.

**Cross-field rules found while probing**, all enforced by the handler:

- `browserSelfProtection.enforcement` is required when `action=enable`
- `dnsOverHttps.failureMode` is required when `action=enable`
- `flushBrowserData.trigger` is required when `action=enable`
- `legacyPasswordManager.disablePasswordExport` must **not** be set when
  `action=enable` — it only applies to `disable`

## Configuration validation

`validations.go` enforces 26 cross-field rules the schema cannot express,
covering 16 of the 61 controls. Every rule was probed against staging: each
one was sent as a create and the API rejected it with a matching
`VALIDATION_ERROR`, except `allowedPrinters.allowSaveAsPdf = true` under
`action = "allowAny"`, which the API accepts and silently discards (`false` is
rejected). The dry run discards it too without an error, so without the check the
apply would fail with "Provider produced inconsistent result after apply"
(TW-51900).

There are no `ConfigValidators`. `resourcevalidator` is presence-only and
reports whenever every path it names is null, with no concept of an absent
parent; every control is an Optional parent, so none of it is safe here.

Three rules that looked necessary were dropped after probing, because the
server fills the attribute in when it is left out:

| dropped rule | why |
| --- | --- |
| `pinCode.minLength` required under `method = "pinCode"` | the server fills in 6 |
| `pinCode.maxFailedAttempts` required under `method = "pinCode"` | the server fills in 5 |
| `identityProvider.profileSource` required under `method = "identityProvider"` | the server fills in `useConfiguredAuthProfile` |

An empty `flushBrowserData.dataTypes` is likewise left alone: the schema's
`SizeBetween(1, 8)` already rejects it.
