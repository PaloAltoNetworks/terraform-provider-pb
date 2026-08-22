# Known Issues

Defects and gaps known as of 2026-08-21. Each entry states what is wrong, how it
manifests, and what fixing it requires. Nothing here is released; the provider has
never been published.

Ordered roughly by severity.

---

## 1. Policy rules cannot be created concurrently

Creating security rules in parallel in one tenant makes some of them fail. Minimal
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

## 2. `pb_security_rule` positioning and priority are not exposed

`positioning` and `priority` are ignored in `generator_config.yml`, so rule
ordering cannot be managed through Terraform. Deferred deliberately; revisit when
rule ordering matters.

---

## 3. Acceptance test coverage

10 acceptance tests, following `.claude/skills/provider-test-patterns`. Both
resources have `_basic` (with `ImportStateVerify`), `_disappears`, and
per-attribute tests. `security_rule` adds `_allControlShapes` (one control from
each of the 24 shapes, exercising the nested lists and the flattened
`authentication_factor` union), `_attributes` (mode change; description set,
changed and cleared) and `_scope` (all five dimensions).

`user_group` uses `ParallelTest`; `security_rule` cannot (issue 1). Membership ids
come from `PB_TEST_USER_IDS`; those tests skip when it is unset.

Two things remain unverified: 59 of 63 controls are only covered structurally, by
shape rather than individually, and the other three rule resources do not exist
yet.

---

## 4. Some control fields cannot be imported

The API accepts fields it never echoes — `allowedPrinters.allowSaveAsPdf` is sent
as `true` and the GET returns only `{"action":"allowAny"}`. For a managed resource
`mergeControls` overlays the response onto what was sent, so the value survives.
On import there is no prior value to merge against, so it cannot be recovered;
`_allControlShapes` lists it in `ImportStateVerifyIgnore`.

---

## 5. `pb_user_group` exposes both `id` and `user_group_id`

The two always hold the same value. `generator_config.yml` aliases `userGroupId` to
`id` and also sets `id_attr: user_group_id`, so both land in the schema.

`provider-resources` is explicit: *"If the API has its own identifier, expose it
under its real meaning and do not add a second, redundant `id`."*

**Fix:** pick one. Removing `id` is the more correct reading, but it is a breaking
schema change, so it should happen before any release.

---

## 6. Duplicate names surface as a misleading API error

Creating a user group whose name already exists returns:

```
400 {"code":"VALIDATION_ERROR","message":"failed to create local group"}
```

There is nothing in that message about names or conflicts. This cost significant
debugging time, and it compounds with partial applies: a create that succeeds
server-side but then fails in the provider (as issue 7 did) leaves an orphan, and
every retry afterwards hits this error and looks like a fresh validation failure.

**Mitigations:** `dev/terraform/cleanup.sh` removes leftover `tf-test-*` groups, and
randomising names in tests (issue 4) avoids the collision entirely.

---

## 7. Fixed, but worth recording: partial applies orphan resources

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

## 8. `configuration_version` still present on data sources

Ignored on all resources (it is a query parameter with a `"draft"` default that the
API never echoes, so it broke every create). Data sources still carry it, where it is
arguably a legitimate filter. Unreviewed — revisit when data sources are implemented.

---

## 9. Codegen cannot see the spec without VPN

`scripts/codegen/generate.sh` fetches `https://idm.staging.talon-sec.com/oas-mtls-federated`,
which is not publicly resolvable. Without VPN, `make generate-schemas` fails at step 1.
`PB_SPEC_URL=file:///path/to/spec.yaml` works around it for offline runs.

---

## 10. Two `controls` fields are dropped by codegen — no longer true, but check

`tfplugingen-openapi` cannot map a `oneOf` or an untyped property, and skips the
**entire resource** rather than the attribute when it meets one. That silently deleted
`security_rule` and `customization_rule` from the generated output.

`collapse_discriminated_oneof.py` and `type_untyped.py` now handle both, so all seven
resources generate. The failure mode is worth remembering: a dropped resource shows up
only as a `WARN` line in codegen output and a missing Go package.
