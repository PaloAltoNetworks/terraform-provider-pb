# TW-53868 — `pb_security_rule`

Branch: `feat/TW-53868/resource-security-rule`
Endpoint: `/v1/policy/security/rules` — POST, GET, PUT, DELETE

Follows the checklist in `CONTRIBUTING.md`. Skills: `/inspect-schema`,
`/implement-crud-types`, `/implement-state-writing`,
`/implement-resource-validations`, `/add-tests`.

## What we are dealing with

208 attributes, 37k generated lines — about 60% of `access_and_data_rule`.

Top level: `controls`, `description`, `id`, `mode`, `name`, `positioning`, `scope`.
Four of those are already-solved territory; `positioning` gets ignored; the
work is `controls`.

**61 controls, and most are trivial:**

| Shape | Count |
| --- | --- |
| `{action}` only | 34 |
| `action` + a domain list | 9 |
| everything else | 18 |

The 18 are where the time goes. The ones that look stateful:

- `allowed_or_blocked_extensions` — `extensions`, `mode`, `risk_level`
- `allowed_printers` — `action`, `allow_save_as_pdf`, `allowed_printers`
- `authentication_factor` — `identity_provider`, `method`, `passkey`, `pin_code`
- `concurrent_number_of_devices` — `limit_mode`, `max_desktop_devices`, `max_mobile_devices`, `max_total_devices`
- `dns_over_https` — `action`, `failure_mode`, `resolver_url`
- `flush_browser_data` — `action`, `data_types`, `interval_hours`, `trigger`
- `browser_lock` — `action`, `idle_timeout_minutes`
- `browser_self_protection` — `action`, `enforcement`
- `block_extensions_by_permissions` — `action`, `blocked_permissions`
- `cookies` — `action`, `excluded_domains`, `included_domains`

---

## 1. Scaffold

- [ ] `make generate-schemas`
- [ ] `make new` → `security_rule`
- [ ] Register in `internal/provider/registry.go`

## 2. Decide what Terraform manages — `/inspect-schema`

- [ ] Add `positioning` to `generator_config.yml` ignores (owned by
      `pb_policy_positions`, as on the other three rule types). Current ignores
      are only `metadata`, `provider`, `configurationVersion`.
- [ ] Check for a `controlSet` equivalent — on `access_and_data_rule` it was
      read-only, Computed, no `Default`, and rendered `(known after apply)`
      on every plan
- [ ] Walk all 61 controls for read-only / derived / request-only fields
- [ ] Check `scope` matches the shared shape so `shared.ValidateScope` and
      `shared.ScopeAPI` apply unchanged

## 3. Probe the API — `/inspect-schema`

The step that saved the most rework last time. Do it before writing conversions.

- [ ] Every attribute with a spec `Default`: omit it, read back. Record
      honoured / returns-something-else / returns-nothing
- [ ] Every boolean: set true, read back; set false, read back. Anything that
      vanishes when false needs restoring at decode (`falsebooleans.go`)
- [ ] Every optional attribute: does it always come back? Anything returned
      only sometimes causes `inconsistent result after apply`
- [ ] Note which constraints the spec enforces at decode — those are already in
      the generated schema and need no provider code
- [ ] Write findings into the package `README.md`; anything the API should fix
      goes in `API_REQUESTS.md`

Probe names prefixed `tf-acc-test-`. Delete by exact id. Never write the token
to disk.

## 4. Types — `/implement-crud-types`

- [ ] `types.go` from cloud-apps' ogen types, not `apispec.yml`
      (`align_read_shapes.py` hides where read and write differ)
- [ ] `json` + `tfsdk` tags on every field; `tfsdk:"-"` for anything outside
      the schema
- [ ] Split read/write structs only where cloud-apps shows a real difference
- [ ] Decode fixups in their own files, not `types.go`

## 5. Correct the schema

- [ ] Plain `Optional` only where omitting it means the response *always*
      omits it. Otherwise `Optional+Computed`
- [ ] `core.Optional` overrides in `schema.go`

## 6. State writing — `/implement-state-writing`

- [ ] `state.go` driven by `tfsdk` tags: `ObjectValueFrom` → `NewXValue`
- [ ] Data source copy against `dsgen`
- [ ] `state_test.go`
- [ ] Verify with an import block: **1 to import, 0 to change**
- [ ] `terraform plan -generate-config-out` succeeds

## 7. CRUD

- [ ] `client.go`, `body.go`, `resource.go` — PUT for updates
- [ ] `body_test.go`: plan as Go structs, expected body as JSON

## 8. Validation — `/implement-resource-validations`

- [ ] Mine the cloud-apps handler — **both** `Validate*Input` and `ToDBO`.
      Skipping `ToDBO` undercounted `access_and_data_rule` 42 to 76
- [ ] Wire `shared.ValidateScope` into `ValidateConfig`
- [ ] `ConfigValidators` only under a `Required` parent
- [ ] Every rule returns early on unknown
- [ ] Probe each rule against staging before trusting it

## 9. Attribute-level plan modification

- [ ] Simple attributes only — string, int, bool

## 10. Tests — `/add-tests`

- [ ] Unit: conversions, fixups through `json.Unmarshal`, validators with
      known *and* unknown cases
- [ ] Acceptance: create-then-update per area, asserting the **plan** as well
      as the applied state
- [ ] Sweepers — register **both** `pb_security_rule` and `pb_security_section`
      in `securityrule/sweep_test.go`, rule first via `Dependencies`. They go in
      one binary because sweepers register per test binary and a dependency
      naming one in another package is never found. The section was shipped
      without a sweeper on purpose, to avoid registering it twice.
- [ ] Add `./internal/provider/resources/securityrule` to the `sweep` target
- [ ] Mutation-test the suite: break the code, confirm tests fail
- [ ] `make generate-schemas` **and** `make generate` before pushing

## 11. Resource-level plan modification — last

- [ ] Nested attributes. Read how cloud-apps fills in omitted values and
      mirror it rather than guessing

---

## Open questions

- Is there a `pb_security_section`? `internal/generated/resource_security_section`
  exists, but it is not in this ticket's scope — confirm.
- Do any of the 61 controls carry feature-flag gates? On `access_and_data_rule`
  those returned 403 and were unreachable from the provider.
- `concurrent_number_of_devices` has three maxima plus a `limit_mode` — likely
  the same "more than one potential default depending on siblings" problem
  raised in the compatibility thread. Probe it early.

## Notes

Untracked on purpose. Not a deliverable.
