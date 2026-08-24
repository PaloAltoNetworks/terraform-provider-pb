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

## 4. A rule cannot be placed inside a section

**Today:** sections can be created, renamed, moved and deleted, but nothing can
be put in them through the public API. Both routes fail, on a tenant where the
identical rule payload succeeds without a section:

```
POST /v1/policy/security/rules
  positioning.target.sectionId = <section id>          -> 500 INTERNAL_ERROR
    (deterministic: retried, and with position top and bottom)

  positioning.target.anchor = {id: <section id>,
                               type: "Section"}        -> 201, but the rule
    comes back with "section": null — placed relative to the section, outside it
```

**Why it matters:** `section` is already a read-only attribute on all four rule
resources, so a practitioner can see which section a rule is in but has no way to
put it there. It makes `pb_*_section` a resource that can only ever hold what was
placed by hand in the UI, and it blocks the obvious configuration:

```hcl
resource "pb_security_section" "tier1" { name = "Tier 1" }

resource "pb_security_rule" "example" {
  positioning = { target = { position = "bottom", section_id = pb_security_section.tier1.id } }
}
```

**What would fix it:** make `sectionId` work, and return a 400 naming the field
rather than a 500 when it cannot. Separately, `anchor` with `type: "Section"`
placing the rule outside the section is at best surprising — if that is intended,
it needs saying, because it silently does something other than what it reads as.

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
