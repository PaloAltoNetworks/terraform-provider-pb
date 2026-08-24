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

## 4. The staging tenant used for testing is corrupted

Not a provider or API defect, and not something to design around. Recorded
because diagnosing it from the outside costs hours.

Creating a rule with `positioning.target.sectionId` set returns a deterministic
500 on this tenant — 0 successes in 12 attempts, against 20/20 for the identical
payload with `sectionId` null or absent. The public API surfaces only:

```
500 {"code":"INTERNAL_ERROR","message":"Failed to create rule"}
```

The `public-api` pod logs the real cause:

```
[WARN]  failed to move id: 0RL...  to position {10 0SR...}.
[ERROR] failed to move rule to requested position
[WARN]  draft mode flag enabled but no configuration versions exist,
        treating as disabled
```

The rule is created, the move into the section fails, and the whole request
500s. The create is rolled back — both rule ids returned NOT_FOUND afterwards —
so this orphans nothing.

The last warning is the tenant defect: draft mode is on with no configuration
versions. `PATCH /positions` and rule `PATCH` place a rule in a section fine on
the same tenant; only the create path fails.

**On a healthy tenant, creating a rule directly into a section works**, so
`section_id` should be modelled as an ordinary create-time field. Do not build a
create-then-PATCH workaround for this.

Worth knowing for whoever reads pod logs next: the service is `public-api` (not
`device-service`), and `.claude/skills/chronosphere-viewer` has the query recipe.

---

## 5. Acceptance test coverage

38 acceptance tests, following `.claude/skills/provider-test-patterns`. Every
resource has `_basic` (with `ImportStateVerify`), `_disappears`, and
per-attribute tests. `security_rule` adds `_allControlShapes` (one control from
each of the 24 shapes, exercising the nested lists and the flattened
`authentication_factor` union), `_attributes` (mode change; description set,
changed and cleared) and `_scope` (all five dimensions).

`user_group` uses `ParallelTest`; `security_rule` cannot (issue 1). Membership ids
come from `PB_TEST_USER_IDS`; those tests skip when it is unset.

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

## 6. Some control fields cannot be imported

The API accepts fields it never echoes — `allowedPrinters.allowSaveAsPdf` is sent
as `true` and the GET returns only `{"action":"allowAny"}`. For a managed resource
`mergeControls` overlays the response onto what was sent, so the value survives.
On import there is no prior value to merge against, so it cannot be recovered;
`_allControlShapes` lists it in `ImportStateVerifyIgnore`.

---

## 7. Enum values on list elements lose their plan-time validator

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

## 8. Duplicate names surface as a misleading API error

Creating a user group whose name already exists returns:

```
400 {"code":"VALIDATION_ERROR","message":"failed to create local group"}
```

There is nothing in that message about names or conflicts. This cost significant
debugging time, and it compounds with partial applies: a create that succeeds
server-side but then fails in the provider (as issue 9 did) leaves an orphan, and
every retry afterwards hits this error and looks like a fresh validation failure.

**Mitigations:** `dev/terraform/cleanup.sh` removes leftover `tf-test-*` groups, and
randomising names in tests (issue 5) avoids the collision entirely.

---

## 9. Fixed, but worth recording: partial applies orphan resources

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

## 10. `configuration_version` still present on data sources

Ignored on all resources (it is a query parameter with a `"draft"` default that the
API never echoes, so it broke every create). Data sources still carry it, where it is
arguably a legitimate filter. Unreviewed — revisit when data sources are implemented.

---

## 11. Codegen cannot see the spec without VPN

`scripts/codegen/generate.sh` fetches `https://idm.staging.talon-sec.com/oas-mtls-federated`,
which is not publicly resolvable. Without VPN, `make generate-schemas` fails at step 1.
`PB_SPEC_URL=file:///path/to/spec.yaml` works around it for offline runs.

---

## 12. Two `controls` fields are dropped by codegen — no longer true, but check

`tfplugingen-openapi` cannot map a `oneOf` or an untyped property, and skips the
**entire resource** rather than the attribute when it meets one. That silently deleted
`security_rule` and `customization_rule` from the generated output.

`collapse_discriminated_oneof.py` and `type_untyped.py` now handle both, so all seven
resources generate. The failure mode is worth remembering: a dropped resource shows up
only as a `WARN` line in codegen output and a missing Go package.
