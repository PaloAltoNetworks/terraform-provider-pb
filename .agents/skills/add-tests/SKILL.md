---
name: add-tests
description: >-
  Add or update unit and acceptance tests for a pb resource — plan-to-body,
  response-to-state, CRUD lifecycle, validations — and implement sweepers.
  Covers building framework values in unit tests without a Terraform runtime,
  asserting the plan rather than only the applied state, mutation-testing your
  own tests, and why sweeper dependencies do not cross packages. Use when
  writing any _test.go in internal/provider/resources, or when a test passes
  but you are not sure it would fail.
metadata:
  lifecycle-status: active
  version: "0.0.1"
---

# Add tests

Four layers, cheapest first. Most bugs die in the first two.

## Unit: conversions

`body_test.go` declares the plan as Go structs and the expected request as
JSON. `state_test.go` goes the other way. Assertions stay explicit and flat —
one `if` per thing — rather than a table of expected structs, which is harder
to read than the code it tests.

Fixups need to go through `json.Unmarshal`, because a Go literal never calls
`UnmarshalJSON`:

```go
var got DataControls
if err := json.Unmarshal([]byte(body), &got); err != nil { ... }
```

## Unit: validations

Build framework values directly and call the validator — no Terraform runtime,
no `TF_ACC`. Three helpers carry it:

```go
// correctly typed null for any attr.Type, including codegen'd ones
func nullOf(t *testing.T, typ attr.Type) attr.Value {
	v, err := typ.ValueFromTerraform(context.Background(),
		tftypes.NewValue(typ.TerraformType(context.Background()), nil))
	...
}

// same with tftypes.UnknownValue
func unknownOf(t *testing.T, typ attr.Type) attr.Value

// a block that is definitely present, every attribute inside it null
func knownObject(t *testing.T, typ attr.Type) basetypes.ObjectValue
```

The third matters more than it looks. A rule that fires on *presence* must be
fed a **known** object — `unknownOf` is correctly ignored by the validator, so
a test using it passes for the wrong reason.

Every validator needs an unknown case. A suite that only feeds known values
will pass while the validator falsely rejects interpolated configs.

Test `ValidateConfig` itself too, not just the helpers it calls — build a real
`tfsdk.Config` from `Schema(ctx)` and a `tftypes` raw value. The helpers can
all be correct while the wiring is broken.

## Prove the tests bite

Green tests are not evidence. Break the code deliberately and check the suite
notices:

```bash
# flip a condition, drop a rule, invert a list membership
go test ./internal/provider/resources/<pkg>/ -run TestValidate 2>&1 | grep -c "FAIL:"
```

Two cautions learned the hard way. Replacing a condition with `if false` can
leave variables unused, which is a **compile error** — grep for
`declared and not used` or you will count a build failure as "not caught".
And a mutation that changes nothing means the condition was redundant, which
is a finding about the code, not a gap in the tests.

## Acceptance: assert the plan, not just the state

The plan is where `MarkComputedNilsAsUnknown` damage shows. An
Optional+Computed attribute the practitioner never configured should stay
**known** across an unrelated change, not become `(known after apply)`:

```go
ConfigPlanChecks: resource.ConfigPlanChecks{
	PreApply: []plancheck.PlanCheck{
		plancheck.ExpectKnownValue("prismabrowser_access_and_data_rule.test",
			tfjsonpath.New("scope"), emptyScope()),
	},
},
```

Checking only the applied state passes while the diff is unreadable.

One multi-step create-then-update test per area of the model, with a config
builder rather than per-test HCL strings. Prefix every name with
`tf-acc-test-` so sweepers can find leftovers.

See `.agents/skills/provider-test-patterns/` for the framework-level reference.

## Sweepers

A run that dies between create and teardown leaves the object in the tenant and
nothing in state, so `CheckDestroy` never sees it.

`internal/provider/acctest/sweep.go` has the shared machinery. The rule that is
easy to get wrong: **sweepers register per test binary**, so `Dependencies`
only resolve inside one package. A section sweeper in its own package declaring
a dependency on the rule sweeper fails with "that sweeper was not found".
Register both in the rule's package:

```go
func TestMain(m *testing.M) { resource.TestMain(m) }

func init() {
	resource.AddTestSweepers("prismabrowser_access_and_data_rule", &resource.Sweeper{...})
	resource.AddTestSweepers("prismabrowser_access_and_data_section", &resource.Sweeper{
		Dependencies: []string{"prismabrowser_access_and_data_rule"},
		...
	})
}
```

`make sweep` runs only the packages that register sweepers, with `-p 1` so one
package's sweep cannot delete rules another package's tests are using. Note
custom flags must come **after** the package list or `go test` never forwards
them.

## Before you push

```bash
make generate-schemas   # the spec pipeline
make generate           # tfplugindocs — CI runs both and diffs
go build ./... && go test ./internal/...
golangci-lint run
```

Running only `scripts/generate.sh` is the trap: it skips docs, so a schema
change with a description in it passes locally and fails CI's `generate` job
with "Unexpected difference in directories after code generation".

## Checklist

- [ ] Conversions covered both directions
- [ ] Every fixup tested through `json.Unmarshal`
- [ ] Every validator has a known-value case and an unknown case
- [ ] Presence rules tested with `knownObject`, not `unknownOf`
- [ ] `ValidateConfig` tested end to end, not only its helpers
- [ ] Mutations injected and confirmed caught
- [ ] Acceptance tests assert the plan as well as the state
- [ ] Sweepers registered per policy family in one binary
- [ ] `make generate` run, not just `generate-schemas`
