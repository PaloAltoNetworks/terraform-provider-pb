---
name: implement-resource-validations
description: >-
  Add configuration validation to a pb resource so the practitioner is stopped
  at plan time by a message naming their attribute, rather than at apply by a
  server 400. Covers mining the cloud-apps handler for rules, deciding between
  ConfigValidators and ValidateConfig, why resourcevalidator is unsafe under an
  Optional parent, and the unknown-value discipline that stops a validator
  rejecting a valid config. Use when writing validations.go, or when the API
  rejects something the provider happily planned.
metadata:
  lifecycle-status: active
  version: "0.0.1"
---

# Implement resource validations

Every rule here is one the API already enforces. Moving it earlier turns a
failed apply into a diff that never starts.

Framework docs:
https://developer.hashicorp.com/terraform/plugin/framework/resources/validate-configuration

## The constraint that shapes everything

Configuration validation runs **offline**. `Configure` has not been called and
there is no API client. So anything needing server state is out of reach:

- does this user / device group / application id exist
- is this rule the tenant baseline
- is this data profile cloud-assisted or on-device
- is this control enabled for the tenant's licence

Those stay with the server. What is left — and it is the large majority — is
cross-field logic over the configuration itself.

## Finding the rules

Read the cloud-apps handler, not the spec. For a policy resource:
`apps/services/device-service/internal/controllers/mtlsopenapi/handlers/policy/`.

Two places per control, and the second is easy to miss:

- `Validate<X>Input` — runs during request validation
- `ToDBO` — runs later during apply, and holds **every feature-flag gate** and
  every enum/parse failure

Mining only the first undercounts badly. On `prismabrowser_access_and_data_rule` it gave
42 data-control rules where there were 76.

## Which entry point

`ConfigValidators` returns `resourcevalidator` validators. They are
**presence-only** — `AtLeastOneOf`, `Conflicting`, `ExactlyOneOf`,
`RequiredTogether`, `All`, `Any`. None inspects a value.

They are also **unsafe under an Optional parent**. `AtLeastOneOf` errors
whenever every listed path is null and has no concept of the parent being
absent, so a validator over `login_controls`' children rejects a config that
simply omits the block. Only use it where the parent is `Required`.

Everything else goes in `ValidateConfig`. In practice that is almost
everything: these APIs are action-discriminated, and nearly every rule reads
"field X is only meaningful when `action` is Y", which no path expression can
see.

Guard an Optional parent by hand instead:

```go
func nested(parent basetypes.ObjectValue, name string) (basetypes.ObjectValue, bool) {
	if parent.IsNull() || parent.IsUnknown() {
		return basetypes.ObjectValue{}, false
	}
	o, ok := parent.Attributes()[name].(basetypes.ObjectValue)
	if !ok || o.IsNull() || o.IsUnknown() {
		return basetypes.ObjectValue{}, false
	}
	return o, true
}
```

## Unknown values are the whole risk

A config interpolating `action` from another resource holds unknown at validate
time. Reject then and you have broken a working configuration — strictly worse
than the late server error you replaced.

The rules fire in two directions and need different helpers. They are **not**
negations of each other, because an unknown is neither:

```go
func isAbsent(v attr.Value) bool  { return v == nil || v.IsNull() || v.IsUnknown() }  // fires on presence
func isSet(v attr.Value) bool     { return v != nil && !v.IsNull() && !v.IsUnknown() } // fires on presence
func isNullFor(v attr.Value) bool { return v == nil || v.IsNull() }                    // fires on absence
```

Use `isAbsent`/`isSet` when the rule triggers because something *is* there, and
`isNullFor` when it triggers because something *is not*. Mixing them up is the
single most common bug, and it only shows up for practitioners using
interpolation.

Same for values: `knownString` returns `("", false)` for unknown, and every
rule keyed on an action should return early when the action is not known.

Lists need two helpers, because some hold objects:

```go
func listLength(v attr.Value) (int, bool)    // counts anything; false when unknown
func knownStrings(v attr.Value) ([]string, bool) // false when the list or any entry is unknown
```

Reading an object list as strings makes a populated list look empty.

## Reuse before writing

`internal/provider/shared/scope_validation.go` already validates `scope` for
every policy resource. Call it rather than reimplementing:

```go
scope, d := config.Scope.ToObjectValue(ctx)
resp.Diagnostics.Append(d...)
shared.ValidateScope(ctx, scope, &resp.Diagnostics)
```

## Guard the attribute names

Lists of attribute names are matched against the config by string. A typo reads
as "not configured" and lets a bad config through silently. Fail at startup
instead:

```go
func init() {
	ctx := context.Background()
	assert := func(object string, attrTypes map[string]attr.Type, names []string) {
		for _, name := range names {
			if _, ok := attrTypes[name]; !ok {
				panic("accessanddatarule: " + name + " is not an attribute of " + object)
			}
		}
	}
	assert("data_controls", gen.DataControlsValue{}.AttributeTypes(ctx), dataControlNames)
}
```

## Verify against the live API

Reading source is not enough — the handler's order differs from the file's, and
the spec sometimes rejects first. Probe each rule with a body that violates
exactly one thing and assert the message. On `prismabrowser_access_and_data_rule`, 134 of
138 probes matched; the mismatches were all constraints the generated schema
already enforced, which need no provider code.

## Checklist

- [ ] Rules mined from both `Validate*Input` and `ToDBO`
- [ ] Nothing requires an API call
- [ ] `ConfigValidators` used only under a `Required` parent
- [ ] Every Optional parent guarded before its children are read
- [ ] Every rule returns early on unknown
- [ ] `isAbsent` / `isSet` / `isNullFor` chosen per direction
- [ ] `shared.ValidateScope` wired in if the resource has `scope`
- [ ] Attribute-name lists asserted in `init()`
- [ ] Rules probed against staging, names prefixed `tf-acc-test-`
