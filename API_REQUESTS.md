# API changes requested

Things the Prisma Browser public API does that make a correct Terraform provider
impossible or awkward. Each entry says what happens, why it matters to Terraform
specifically, and what would fix it.

Ordered by how much they cost us.

---

## 1. GET should return the resource's persisted state, in a stable shape

**Today:** the GET response for `access_and_data_rule` includes a different set of
`tracking` fields depending on `logLevel`, and omits fields it holds values for.
From `access_and_data_policy_get_rule_by_id.go` on master:

```go
if logLevel == On                    { tracking.ShouldLogQueryParams = ... }
if logLevel == On || == Anonymized   { tracking.ShouldLogSpaNavigationEvents = ... }
if logLevel == Enhanced              { tracking.EvidenceType = ... }
if (logLevel == On || == Enhanced) &&
   dataControls.GenAIPrompt.IsSet()  { tracking.ShouldLogGenAiPrompt = ... }
```

Observed:

| `logLevel` | fields returned |
|---|---|
| `off` | `logLevel`, `sessionRecording` |
| `anonymized` | + `shouldLogSpaNavigationEvents` |
| `on` | + `shouldLogQueryParams` |
| `enhanced` | `logLevel`, `sessionRecording`, `shouldLogSpaNavigationEvents`, `evidenceType` |

Note `enhanced` *drops* `shouldLogQueryParams`, so it is not merely additive. The
same handler also forces `logLevel: off` for pre-login rules "regardless of the
persisted value", so the response can contradict the database.

**Why it matters:** Terraform keeps a copy of the resource in state and re-plans
against it. A field that is absent from the response becomes null in state. For an
Optional+Computed attribute with a null config *and* null state, Terraform plans
`unknown` — the provider is permitted to fill it. It never does, so the plan never
settles. Measured on a minimal rule: 19 such attributes, which mark the resource as
updating, which invalidates 13 more computed attributes that *do* hold values. A
57-line diff from a configuration that changed nothing.

The deeper problem is that omission is ambiguous. The provider cannot distinguish:

- the field is unset
- the field is set but not applicable right now
- the field is set and the server simply did not mention it

**What would fix it:** always return every field of the resource, with the value
actually persisted, regardless of whether it is currently applicable. Null when the
server holds nothing. If a field must be suppressed (the pre-login case), the
response needs to say so explicitly rather than silently projecting a different
shape.

### Caveat: this conflicts with #2 as written

Naively removing the gates breaks GET -> PUT round-tripping. The write path
*rejects* exactly the fields the read path omits, and the two are currently
consistent with each other:

| field | GET (`get_rule_by_id.go:209-232`) | POST/PUT (`post_rule.go:648-669`) |
|---|---|---|
| `shouldLogQueryParams` | omitted unless `logLevel=on` | rejected unless `logLevel=on` |
| `evidenceType` | omitted unless `enhanced` | rejected unless `enhanced` |
| `shouldLogGenAiPrompt` | omitted unless `on`/`enhanced` | rejected unless `on`/`enhanced` |

So a GET on a `logLevel:off` rule that returned `evidenceType` would 400 when fed
straight back to PUT — breaking every existing client, not just Terraform.

The version of this ask that does not conflict: **emit the key with an explicit
`null`** when the field is not applicable, rather than omitting it, and have the
write path treat an explicit null as absent. Null is a *known* value, so the
attribute goes null-in-state instead of absent-then-unknown, and the plan settles.
Nothing legal today becomes illegal. Cost is `OptBool` -> `OptNilBool` in
`AccessAndDataTracking.yaml`, an ogen regenerate, and a null-tolerance branch in the
two validators.

**Current status:** not requested. Worked around provider-side instead — see
KNOWN_ISSUES.md #2. The workaround is a scoped resource-level plan modifier and it
carries real costs (an attribute removed from configuration inside a pinned subtree
does not take effect), so this ask is still worth doing.

---

## 2. Reject input that will not be honoured

**Today:** mostly good. `evidenceType` under the wrong `logLevel` is rejected:

```
evidenceType is only applicable when logLevel is 'enhanced'
tracking.shouldLogGenAiPrompt requires dataControls.genAIPrompt
```

That is exactly the right behaviour and we would like it to be universal.

Elsewhere it is not. `allowedPrinters.allowSaveAsPdf` on `security_rule` is
accepted and then never echoed, so the provider cannot tell whether it took
effect.

`device_group`'s `csZtaScore` is a second case, and a sharper one. `basicScore`,
`overallScore` and `breakdownScores` are mutually exclusive with a silent
precedence. Sending all three returns 201 and persists only `basicScore`:

```
POST {"csZtaScore":{"enabled":true,"basicScore":"Medium",
      "overallScore":{...},"breakdownScores":{...}}}       -> 201
GET  {"csZtaScore":{"enabled":true,"basicScore":"Medium"}} -- the other two are gone
```

Terraform reports this as "provider produced inconsistent result after apply",
which is loud but blames the provider for the server discarding accepted input.
A 400 naming the conflict would be correct.


### Conditional rules found by exercising the API, 2026-08-25

Building three maximal `access_and_data_rule` configurations surfaced fourteen
constraints that exist only in the handler. None is in the OpenAPI spec, so none
can become a plan-time validator, and each is an apply-time 400:

```
access:      userPrompt only when action is 'prompt'
             customDialogText only when action is 'block'
             authenticationDurationMinutes only when mfaRequired is true
             customLabel requires addressBarLabel to be 'custom'
userPrompt:  durationMinutes only when mode is 'adminApproval'
formLogin:   mfaRequired not allowed when action is 'blockAll'
passkeyLogin: userPrompt not allowed when action is 'allow'
             mfaRequired not allowed when action is 'block'
socialLogin: userPrompt not allowed when action is 'allowAll'
             providers required when action is 'blockSpecific'
print:       userPrompt not allowed when action is 'block'
nonWeb:      allowManualConnection cannot be true when accessMode is 'none'
fileDownload: filters not allowed when applyOn is 'any'
webUserInteraction: selectors must be empty when action is 'disable'
```

Two more are tenant state rather than request validation, and cannot be
expressed in a spec at all: `livePageScanning.oauthProtection` is "not available
for this tenant", and `typingGuard` / `webpageDataMasking` fail with "the
selected data profile is not compatible with one or more of the configured data
controls".

This is the concrete cost of #3. Every one was found by trial and error against
staging, each costing a round trip.

### Silent normalisation

`securityRule.controls.javaScriptV8JitAndWebAssembly.action` accepts
`disableJitAndWebAssembly` and returns `disableAdvancedOptimizations`. Both are
valid enum members. Terraform reports this as "inconsistent result after apply"
and blames the provider. Reproduced 2/2 on the current tenant; it passed on the
previous one, so it appears tenant- or flag-dependent.

`applications.saas.specific.urls` is asymmetric: written as objects
(`{url, strict_mode}`), returned as bare strings. `strict_mode` is not returned
at all. The provider now decodes both shapes and carries `strict_mode` over from
the request, but a symmetric response would be better.

**Why it matters:** silently-ignored input becomes a lie in Terraform state — the
practitioner's configuration says one thing, the server holds another, and nothing
ever reports the difference. A 400 is strictly better: loud, immediate, and it
names the field.

**What would fix it:** any field the server will not honour should be a validation
error, never a silent drop.

---

## 3. Express conditional requirements in the OpenAPI spec

**Today:** rules like "`evidenceType` requires `logLevel: enhanced`" and
"`shouldLogGenAiPrompt` requires `dataControls.genAIPrompt`" exist only in handler
code. `device_group` adds another: every `mobileOsVersion` os entry must carry
`latest: true`, or the create is rejected whatever the version — while the spec
marks `latest` optional and only `enabled`/`version` required. The rejection is a
bare `VALIDATION_ERROR: failed to create device group` that names no field, so it
took a six-case bisect against the API to find. Similarly `allowedOrBlockedExtensions.riskLevel` is rejected unless
`mode = blockByListOrRisk`, and `browserSelfProtection.enforcement` is required
when `action = enable`.

**Why it matters:** the provider schema is generated from the spec, so these
constraints cannot be expressed as plan-time validators. Practitioners hit them as
apply-time 400s, after Terraform has already begun changing infrastructure.

**What would fix it:** encode them in the spec where OpenAPI allows
(`dependentRequired`, `allOf`/`if`/`then`), or publish them in a machine-readable
form we can generate validators from. Even a documented list would let us hand-write
validators.

---

## 4. `/v1/users` does not accept `configurationVersion`

**Today:** `configurationVersionParameter` is referenced by 28 paths in
`mtls-devices.yml`, including both `/v1/user-groups` and `/v1/user-groups/{id}`,
and defaults to `draft`. `/v1/users` is not one of them — it declares 12 query
parameters and that is not among them, so it resolves only against the active
version:

```
GET /v1/users?groupId=<id>&configurationVersion=draft
-> 400 unsupported query parameter(s): configurationVersion
```

**Why it matters:** membership is the one part of a user group the group's own
GET does not return, so it has to be read from `/v1/users?groupId=`. A group
created through the API lives in the draft — it 404s under
`configurationVersion=active` — and its members are therefore invisible to the
only endpoint that can report them. The provider writes `user_ids`, cannot read
them back, and plans to add them again on every run.

This is a read gap, not a write failure. The membership is written: `user_groups`
carries `configuration_version_id` (added in `20260226182642_user_group_draft`),
and `user_group_users` hangs off the draft group row, so the association is
versioned with its group. `users` itself has no `configuration_version_id` and
cannot exist in a draft, which is presumably why the parameter was left off.

**What would fix it:** add `configurationVersionParameter` to
`/oas-mtls/v1/users` and scope the `groupId` filter to the requested version.
Users are unversioned, so the parameter would only affect which group rows the
filter resolves against.

Alternatively, return members on `GET /v1/user-groups/{id}`, which is already
version-aware. That would also remove a round trip.

---

## 5. Policy rules cannot be created concurrently

**Today:** creating rules in parallel in one tenant fails. Reproduced without
Terraform — three concurrent POSTs to `/v1/policy/security/rules`, identical but
for `name`:

```
serial:      3/3 -> 201
concurrent:  2/3 -> 201, 1/3 -> {"code":"INTERNAL_ERROR","message":"Failed to create rule"}
```

Seen on both security and sign-in rules.

**Why it matters:** Terraform creates resources in parallel by default
(`-parallelism=10`), so any configuration declaring several rules will hit this. It
is reported as `INTERNAL_ERROR` rather than a 409 or 429, so a client cannot tell a
retryable contention failure from a genuine fault and cannot safely retry.

**What would fix it:** make concurrent creation safe, or return a distinguishable
status (409/429) so clients can back off. A plausible cause is the server-assigned
`priority` racing while computing the next position.

---

## 6. Duplicate names report as an internal-sounding error

**Today:** creating a user group whose name already exists returns:

```
400 {"code":"VALIDATION_ERROR","message":"failed to create local group"}
```

**Why it matters:** nothing in that message mentions names or conflicts. It cost
real debugging time here, and it is indistinguishable from a genuine validation
failure — which matters because a partially-failed apply can leave an orphan whose
only symptom is this error on every retry.

**What would fix it:** name the conflict, e.g. `a user group named "x" already
exists`, ideally as a 409.
