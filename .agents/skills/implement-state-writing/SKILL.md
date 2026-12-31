---
name: implement-state-writing
description: >-
  Convert an API response into Terraform state for a pb resource, using tfsdk
  tags and reflection rather than per-attribute mapping. Covers the
  ObjectValueFrom-then-NewXValue bridge for codegen'd object types, why
  reflection cannot be pointed straight at a generated value, why a struct
  literal of one reads as null, and how to verify with import. Use when writing
  or reviewing state.go, when state comes back null for a populated response,
  or on "Provider produced inconsistent result after apply".
metadata:
  lifecycle-status: active
  version: "0.0.1"
---

# Implement state writing

The goal is no per-attribute mapping code. The `tfsdk` tags in `types.go`
already describe the mapping; reflection reads them.

Background on the three ways an object attribute can be typed:
`wiki/guides/writing-object-state.md`.

## The bridge

`tfplugingen-framework` emits a custom type per object attribute —
`AccessValue`, `AccessType`. The model field is that type, not `types.Object`.
Reflection cannot produce one directly, so convert in two steps:

```go
func accessState(ctx context.Context, apiValue *Access, diags *diag.Diagnostics) gen.AccessValue {
	attrTypes := gen.AccessValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return gen.NewAccessValueNull()
	}
	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return gen.NewAccessValueNull()
	}
	stateValue, d := gen.NewAccessValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}
```

`ObjectValueFrom` reflects the plain tagged struct into an ordinary
`types.Object`. `NewAccessValue` lifts that into the generated type. Every
object attribute follows this shape, so the functions are near-identical and
should stay written out rather than folded into a generic helper.

## Two traps

**Reflection does not work on a generated value.** `reflect.FromValue` checks
`val.(attr.Value)` before it looks at the Go kind. `AccessValue` satisfies
`attr.Value`, so it is handed straight back and the `tfsdk` tags are never
read. Passing one to `ObjectValueFrom` gives "Unable to Convert Object Value".
Reflect the plain struct; bridge afterwards.

**A struct literal of a generated type is null.** `AccessValue{Action: ...}`
leaves the unexported `state` field at its zero value, which is
`attr.ValueStateNull`. Every field you set is discarded, silently. Always use
`NewXValue`, `NewXValueNull` or `NewXValueUnknown`.

## Fold into the plan, not a zero model

`StateFromAPI(ctx, api, current, diags)` takes the plan on create and update,
the prior state on read. Starting from a zero model loses write-only attributes
the API never returns.

## Reconstructing what the API omits

Where the API encodes something by absence, rebuild it. `authentication_state`
is reported only for pre-login rules, and absence means `"authenticated"` —
so the attribute is `computed_optional` and state writing fills it in. This
only holds while the attribute stays Computed and the reconstruction always
returns a value; a computed nil in a later plan is a bug.

Prefer doing this at the decode boundary (`UnmarshalJSON`) when it is about the
wire shape, and in `state.go` only when it is about Terraform semantics.

Which attributes need it is a question for `/inspect-schema`: it is the output
of probing every `Default` and every optional attribute the API returns only
sometimes.

## Data sources

The generator emits a package per resource *and* per data source, so
`dsgen.AccessValue` and `gen.AccessValue` are unrelated Go types even when the
schemas are identical. `DataSourceStateFromAPI` is the resource's conversions
with `dsgen`'s attribute types substituted. Keep them adjacent so they drift
together.

## Verifying

Unit tests are necessary but not sufficient. Two live checks catch what they
miss:

Point an import block at a live rule and plan. The only acceptable output is
**1 to import, 0 to change** — any change means a round-trip is lossy:

```hcl
import {
  to = prismabrowser_access_and_data_rule.example
  id = "0RL01M4B0MR68Z32P1R2806RW7PT9"
}
```

```bash
terraform plan -generate-config-out=generated.tf
```

The second is stricter — it fails on any Required attribute the state does not
supply, so it finds gaps a clean plan hides.

## Checklist

- [ ] Every object attribute goes through `ObjectValueFrom` → `NewXValue`
- [ ] No struct literals of generated value types
- [ ] `nil` maps to `NewXValueNull()`, not a zero struct
- [ ] Folded into the plan/prior state, not a zero model
- [ ] Data source conversions mirror the resource's
- [ ] Import then plan is clean
- [ ] `-generate-config-out` succeeds
