# Known Issues

Defects and gaps known as of 2026-08-21. Each entry states what is wrong, how it
manifests, and what fixing it requires. Nothing here is released; the provider has
never been published.

Ordered roughly by severity.

---

## 1. Policy rules cannot be created concurrently

Creating policy rules in parallel in one tenant makes some of them fail (seen on
both security and sign-in rules). Minimal
reproduction, no Terraform involved — three POSTs to
`/v1/policy/security/rules`, identical except for `name`:

```
serial:      3/3 -> 201 {"id": ...}
concurrent:  2/3 -> 201, 1/3 -> {"code":"INTERNAL_ERROR","message":"Failed to create rule"}
```

Two things make this worse than a plain race:

- It is reported as `INTERNAL_ERROR`, not a 409/conflict or a 429, so a client
  cannot tell a retryable contention failure from a genuine server fault.
- Terraform parallelises resource creation by default (`-parallelism=10`), so any
  configuration declaring several rules will hit it — this is not only a test
  concern.

**Hypothesis, unverified:** rules carry a server-assigned `priority`, and
concurrent inserts race while computing the next position. Worth confirming with
the API owners before any provider-side workaround.

**In the provider:** nothing. The acceptance tests use `resource.Test` rather than
`resource.ParallelTest` to stay stable, which is a deliberate deviation from
`provider-resources`. Serialising writes behind a mutex or retrying on
INTERNAL_ERROR would both paper over a server bug and were not done.

---

## 2. `pb_access_and_data_rule` reaches a stable plan only via a plan modifier

**Status:** worked around and registered. The resource is in
`provider.Resources()`, its plan settles, and its acceptance tests run with
everything else.

The conversions are written — all five nested trees and the 118 object types
beneath them — and create succeeds. Before the workaround the resource never
converged: the plan after a successful apply was 57 lines, every one a computed
attribute going to `(known after apply)`.

**Cause, measured rather than inferred.** Dumping the plan JSON shows *zero*
concrete before/after differences. The update is driven entirely by 19 attributes
that are null in state, null in config, and Optional+Computed — Terraform plans
`unknown` for those, because the provider is allowed to fill them. That marks the
resource as updating, which then invalidates 13 further computed attributes that do
hold values.

They are null in state because the API omits them. See API_REQUESTS.md #1: the GET
returns a different field set depending on `logLevel`, and the server code gates
each field explicitly.

**Workaround, implemented** in `internal/provider/access_and_data_rule_plan.go`.
A resource-level `ModifyPlan` walks the raw plan with `tftypes.Transform` and
replaces each unknown with the prior state value. Doing it once at resource level
rather than per attribute is deliberate: `UseStateForUnknown` as an attribute-level
modifier panics on these generated nested object types, because `ValueFromObject`
is strict about the concrete type it receives (framework #754/#767).

Pinning a **null** prior is the point of the exercise, not an edge case: an omitted
GET field lands in state as null, and null is a *known* value, so pinning it is
what lets the plan settle.

Scope is explicit rather than global, and the boundary matters:

- Pinned: `access`, `applications`, `tracking`, `data_controls`, `login_controls`,
  `scope`, `authentication_state`, `section`, `control_set`.
- `priority` is pinned **conditionally** — only when `positioning` is unchanged
  between state and plan. The server reassigns priority when a rule moves, and a
  move is requested through `positioning`, so that is the honest signal. Pinning it
  unconditionally reproduces the "inconsistent result after apply" bug already
  fixed once on `security_rule` (a moved rule came back 1 -> 35).

Two known holes:

- Removing an attribute from configuration inside a pinned subtree plans as unknown
  and is pinned back to its prior value, so the removal does not take effect. This
  is the same trade `UseStateForUnknown` makes everywhere else.
- If a gating attribute changes (say `logLevel` `on` -> `enhanced`), prior state for
  `evidence_type` is null but the server will now populate it, so the plan says null
  and the apply returns `screenshots` — "provider produced inconsistent result".
  Loud and correct rather than silent drift, and only on gate transitions.

The clean fix is still API_REQUESTS.md #1. No static schema marking can be correct
for an attribute whose server-populated-ness depends on a sibling's runtime value.

---

## 3. The staging gateway drops connections during a full suite run

Individual tests and single-resource runs are stable. A full `go test ./...`
against staging takes ~5 minutes of continuous traffic and intermittently loses
one test to a gateway 5xx — a different test each time, and always green on
re-run. Captured examples:

```
DELETE /v1/policy/customization/rules/... -> 502
  {"faultstring":"Unexpected EOF at target",
   "errorcode":"messaging.adaptors.http.flow.UnexpectedEOFAtTarget"}

GET /v1/policy/security/sections/...      -> 503
  upstream connect error or disconnect/reset before headers.
  reset reason: remote connection failure ... Connection refused
```

Observed hitting `TestAccCustomizationRule_basic`, `TestAccSignInRule_attributes`,
`TestAccUserGroup_rename` and `TestAccSecuritySection_basic` on different runs. In
one measured pair of consecutive full runs, one had two such failures and the next
was clean at 56 passes.

This is the gateway rather than the provider: the errors are transport-level and
carry no API error body. Worth distinguishing from issue 1, which is a
deterministic `INTERNAL_ERROR` from concurrent creation and has a real server
cause. No provider-side retry was added — that would mask both.

Note when verifying: `go test` caches a passing package result, so a re-run can
report `ok (cached)` without executing. Use `-count=1`.

---

## 4. `pb_user_group.user_ids` is write-only

**Status:** worked around. The resource works and its tests pass; membership
changed outside Terraform is not detected.

Membership is not part of the group object, and the only endpoint that reports
it — `GET /v1/users?groupId=` — does not accept `configurationVersion`, so it
resolves only against the active version. A group created through the API lives
in the draft, where that endpoint cannot see it. Reading membership back returned
nothing, `user_ids` went null in state, and the next plan proposed adding every
member again:

```
~ resource "pb_user_group" "test" {
    + user_ids = [ "0UR01KT760...", "0UR01KTPQW..." ]
  }
```

Membership *is* written, so this is a read gap rather than a write failure.
Verified in `cloud-apps`: `user_groups` gained `configuration_version_id` in
migration `20260226182642_user_group_draft`, and `user_group_users` FKs to the
group row, so the association is versioned with its group. `users` has no such
column and cannot exist in a draft, which is why the parameter is absent from
`/v1/users`.

**Workaround.** `Read` keeps the configured `user_ids` instead of overwriting it
with the empty result, the same treatment `positioning` gets on the rule
resources. `user_ids` is in `ImportStateVerifyIgnore`, since an imported group has
no members to recover.

**Reverting this is a three-line change** once `/v1/users` accepts
`configurationVersion` (API_REQUESTS #4): restore the `ListMembers` call in
`Read`, which the surrounding comment spells out, and bring back `mergeMembers` /
`sameSet` from git history — they handled the ordered-list-versus-unordered-set
mismatch and were deleted rather than left dead.

Two earlier diagnoses were wrong and are recorded so they are not repeated: it is
not that membership fails to write (an unvalidated bogus user id also returns
201, which says nothing about the write), and it is not an scm-vs-local provider
mismatch (a `cie` user behaves identically).

---

## 5. Historical: the first staging tenant was corrupted

Kept because the symptom is distinctive and cost hours. Superseded — testing
moved to a healthy tenant on 2026-08-24.

On the old tenant, creating a rule with `positioning.target.sectionId` returned a
deterministic 500 (0 successes in 12 attempts, against 20/20 without it). The
`public-api` pod logs showed the rule being created and the move into the section
then failing:

```
[WARN]  failed to move id: 0RL... to position {10 0SR...}.
[ERROR] failed to move rule to requested position
[WARN]  draft mode flag enabled but no configuration versions exist,
        treating as disabled
```

The last line was the tenant defect. The create was rolled back, so it orphaned
nothing. On the current tenant the same call succeeds 3/3 and the rules read back
with the correct section, so `section_id` is an ordinary create-time field.

Worth knowing for whoever reads pod logs next: the service is `public-api` (not
`device-service`), and `.claude/skills/chronosphere-viewer` has the query recipe.

---

## 6. Acceptance test coverage

38 acceptance tests, following `.claude/skills/provider-test-patterns`. Every
resource has `_basic` (with `ImportStateVerify`), `_disappears`, and
per-attribute tests. `security_rule` adds `_allControlShapes` (one control from
each of the 24 shapes, exercising the nested lists and the flattened
`authentication_factor` union), `_attributes` (mode change; description set,
changed and cleared) and `_scope` (all five dimensions).

`user_group` uses `ParallelTest`; `security_rule` cannot (issue 1). Membership ids
come from `PB_TEST_USER_IDS`; those tests skip when it is unset, and
`_userIDs` needs three ids where the current tenant has three users total.
Two of the `user_group` tests fail for the reason in issue 4, not for anything
the provider does.

`sign_in_rule` and `customization_rule` have the same suite, minus the controls
tests where they do not apply. customization_rule additionally covers its flat
and nested control families, including the deeply nested lists and the
enterprise_browser_policies value that the spec leaves untyped.

Coverage is by shape rather than per control: 59 of security_rule's 63 and most
of customization_rule's 48 are exercised through a representative of their shape,
not individually. `access_and_data_rule` has `_basic` and `_disappears`, plus five
unit tests covering the plan modifier — including that `priority` is pinned only
when `positioning` is unchanged. Its control trees are not yet covered by shape.

The four `pb_*_section` resources share one implementation, so the suite runs in
full against `security_section` (`_basic` with `ImportStateVerify`, `_positioning`,
`_disappears`) and `_allFamilies` smoke-tests all four against their own endpoint,
which is what would catch a mis-wired base path. `positioning` is in
`ImportStateVerifyIgnore`: the API never returns it.

`device_group` has `_basic` (rename in place), `_attributes` (one check from each
of the five common shapes), `_disappears`, `_repeatedNestedNames`, `_deepNesting`
and `_mobileOsVersion` — 13 of its 28 checks. The last two cover the structures
nothing else reaches: an object three levels deep (`cs_zta_score`), a list inside
a list (`registry`, also the only user of the `type_` keyword escape), a
single-nested object inside list elements (`client_certificate.dn`), and the
android/ios pair that share a shape but get distinct generated types. The last
one is deliberate: `mac_os`/`win` appear under both `file_existence` and
`running_processes`, `systems` under two checks, and `versions` under all three
`os_version` families, each with a different shape. Codegen gives each its own Go
type, and pairing one wrongly would put Windows fields under the macOS list —
which no other test would notice.

---

## 7. Some control fields cannot be imported

The API accepts fields it never echoes — `allowedPrinters.allowSaveAsPdf` is sent
as `true` and the GET returns only `{"action":"allowAny"}`. For a managed resource
`mergeControls` overlays the response onto what was sent, so the value survives.
On import there is no prior value to merge against, so it cannot be recovered;
`_allControlShapes` lists it in `ImportStateVerifyIgnore`.

---

## 8. Enum values on list elements lose their plan-time validator

`stringvalidator.OneOf` is generated for a scalar enum attribute but not for the
elements of a list. `device_group`'s vendor lists are the clearest case:
`diskEncryption.specificVendors` (99 members), `firewall.specificVendors` (123)
and `endpointProtection.selectedVendors` (267) all generate as a plain
`ListAttribute` of `types.StringType`.

An invalid value therefore survives planning and fails at apply:

```
400 VALIDATION_ERROR: invalid: attributes (invalid: diskEncryption
    (invalid: specificVendors (invalid: [0] (invalid value: BitLocker))))
```

That is the same complaint as API_REQUESTS.md #3 but with a different cause: the
constraint *is* in the spec, and the generator drops it. A transform could attach
the validator to the element type, or the lists could be hand-validated.

---

## 9. Duplicate names surface as a misleading API error

Creating a user group whose name already exists returns:

```
400 {"code":"VALIDATION_ERROR","message":"failed to create local group"}
```

There is nothing in that message about names or conflicts. This cost significant
debugging time, and it compounds with partial applies: a create that succeeds
server-side but then fails in the provider (as issue 10 did) leaves an orphan, and
every retry afterwards hits this error and looks like a fresh validation failure.

**Mitigations:** `dev/terraform/cleanup.sh` removes leftover `tf-test-*` groups, and
randomising names in tests (issue 6) avoids the collision entirely.

---

## 10. Fixed, but worth recording: partial applies orphan resources

Three `pb_user_group` defects were found by running against staging, all now fixed:

- `name` was typed `types.String` in the request body, so `json.Marshal` emitted the
  framework's internal struct: `decode field "name": unexpected byte 123 '{'`.
- `stateFromAPI` never read `userGroupId` back, so it stayed unknown after apply and
  Terraform aborted with *"Provider returned invalid result object after apply"* —
  **after** the POST had already succeeded, orphaning a live group.
- `stateFromAPI` overwrote every field unconditionally, nulling `configuration_version`
  whose schema default had already resolved to `"draft"` in the plan
  (*"provider produced inconsistent result after apply"*).

The general lesson is in the second one: when a provider errors after a successful
write, the resource exists but the state does not. Deleting the state file to "start
clean" makes it permanent.

---

## 11. Fixed: `configuration_version` is no longer a practitioner concern

It was ignored on resources (a query parameter with a `"draft"` default that the
API never echoes, so it broke every create) but still generated on four data
sources, where it looked like a legitimate filter.

It is not one. Reads must be draft-scoped or the provider cannot read back what
it just wrote, so the version is now chosen in one place — `withDraftVersion` in
`internal/provider/client` — and applied to every GET on a versioned endpoint. Choosing it
is not the practitioner's decision, so the attribute is ignored everywhere and no
longer appears in any generated schema.

The 15 endpoints serving unversioned runtime data (users, devices, user-requests,
integrations, configuration-management) reject the parameter with a 400 and are
skipped by prefix.

---

## 12. Docs and CI

`make generate` renders `docs/` from the schemas plus `examples/`, and every
registered resource now has both. The template's `pb_example` scaffolding is
gone — it documented a resource that never existed.

`type_` and `import_` appear in the docs as attribute names. They are the
Go-keyword escapes from `escape_go_keywords.py` pass 1, not the dedup suffixes
that issue 11 removed, and they are load-bearing: the generator cannot emit a Go
field called `type`. They are the one place the implementation still shows
through to practitioners.

CI is split by what it can reach:

- `test.yml` runs on pull requests: build, lint, docs-drift, and **unit tests
  only**. It deliberately does not set `TF_ACC`. Forks have no secrets, and with
  `TF_ACC=1` and no credentials every `TestAcc*` skips while the job still exits
  0 — indistinguishable from a green run.
- `nightly.yml` runs at 02:00 UTC: regenerates from the live spec and reports
  drift, then runs the full acceptance suite against staging. It fails loudly if
  the credentials are missing, for the reason above, and uses `-count=1` because
  a cached `ok` would report success without contacting the API.

The nightly is serialised on a `concurrency` group: there is one staging tenant
and the tests create real rules in it, so overlapping runs would fight over names
and priorities.

**Note:** an earlier version of this entry said the spec was unreachable without
VPN. It is not — `idm.staging.talon-sec.com` resolves publicly and the nightly
fetches it directly. `PB_SPEC_URL` still overrides it for offline runs.

---

## 13. Two `controls` fields are dropped by codegen — no longer true, but check

`tfplugingen-openapi` cannot map a `oneOf` or an untyped property, and skips the
**entire resource** rather than the attribute when it meets one. That silently deleted
`security_rule` and `customization_rule` from the generated output.

`collapse_discriminated_oneof.py` and `type_untyped.py` now handle both, so all seven
resources generate. The failure mode is worth remembering: a dropped resource shows up
only as a `WARN` line in codegen output and a missing Go package.
