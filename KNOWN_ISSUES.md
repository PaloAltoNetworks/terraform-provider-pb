# Known Issues

Defects and gaps known as of 2026-08-21. Each entry states what is wrong, how it
manifests, and what fixing it requires. Nothing here is released; the provider has
never been published.

Ordered roughly by severity.

---

## 1. `pb_security_rule` is unusable and unregistered

**Status:** blocking. Withheld from `provider.Resources()` so it cannot be reached.

The API requires `controls` on create and rejects an empty object:

```
POST /v1/policy/security/rules -> 400
decode field "controls": object properties number 0 less than minimum 1
```

The spec confirms it: `controls` is in the POST body's `required` list and
`SecurityControls` carries `minProperties: 1`. There is no valid `security_rule`
without at least one control, so the resource cannot function until the controls
tree is translated to the wire format.

The tree is 63 controls in 24 distinct shapes; 42 of them collapse into three
shared shapes (`{action}` ×34, `{action, excluded_domains}` ×5,
`{action, included_domains}` ×3), leaving 21 bespoke. `Create`/`Update` currently
call `validateControls`, which raises an explicit error rather than silently
dropping a configured block.

**Fix:** hand-write the config→wire conversion for every control, with unit tests
per shape. Same work then applies to `sign_in_rule`, `customization_rule` and
`access_and_data_rule`.

---

## 2. `pb_security_rule` never reconciles `controls` on read

**Status:** blocking, same resource.

`stateFromAPI` maps `id`, `name`, `mode`, `description`, `scope`, `section` and
`policy_profile`, but not `controls`. State therefore keeps whatever the plan had.
Once controls can be written, drift in them would be invisible and the resource
would report success while state and server disagree.

**Fix:** the read-side half of issue 1.

---

## 3. Scaffolding resources are still registered

`provider.go` still exposes the template's example objects:

- `NewExampleEphemeralResource` in `EphemeralResources`
- `NewExampleDataSource` in `DataSources`
- `NewExampleFunction` in `Functions`
- `NewExampleAction` in `Actions`

These are HashiCorp scaffolding, not Prisma Browser features, and would ship as
public surface. Their `_test.go` files are also the only tests currently exercising
the provider server.

**Fix:** delete them once at least one real data source exists.

---

## 4. Acceptance tests do not follow the repo's own test guidance

`internal/provider/user_group_test.go` diverges from `.claude/skills/provider-test-patterns`
and `provider-resources` in several ways:

- No `_disappears` test (delete out of band, expect a recreate plan, not an error).
- No `CheckDestroy`, so a leaked resource fails nothing.
- Uses `resource.ComposeAggregateTestCheckFunc` + `TestCheckResourceAttr` instead of
  `ConfigStateChecks` with `statecheck`/`knownvalue`/`tfjsonpath`.
- Resource names are hardcoded (`tf-test-group`) rather than randomised. This is not
  cosmetic — see issue 6.
- Test names (`TestAccUserGroup_CreateAndRead`) do not follow the
  `TestAcc{Resource}_{description}` grammar; the skill expects `_basic`.
- `resource.Test` rather than `resource.ParallelTest`.

Nothing has been verified by `make testacc`; all end-to-end verification so far was
manual, through `dev/terraform`.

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
