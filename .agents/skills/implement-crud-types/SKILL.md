---
name: implement-crud-types
description: >-
  Write the Go wire types for a pb resource — the request body and response
  shapes — with json and tfsdk tags so reflection can carry both directions.
  Covers when one struct serves read and write versus when they must split,
  tfsdk:"-" for attributes outside the schema, and where decode-time fixups
  belong. Use when adding types.go for a new resource, when reflection reports
  "Struct defines fields not found in object", or when the API's read shape
  does not match what it accepts on write.
metadata:
  lifecycle-status: active
  version: "0.0.1"
---

# Implement the CRUD types

`types.go` holds types and nothing else. No methods, no conversions, no
`UnmarshalJSON`. Anything with behaviour goes in its own file beside it.

## Tags

Every field carries both:

```go
type Access struct {
	Action           string            `json:"action" tfsdk:"action"`
	MfaRequired      *bool             `json:"mfaRequired,omitempty" tfsdk:"mfa_required"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}
```

`json` is the wire name. `tfsdk` is the schema attribute name, which is
snake_case and comes from the generated schema — read it from
`internal/generated/resource_<name>/`, do not guess.

The tag sets must match the schema's attribute set **exactly, in both
directions**. Every exported field needs a `tfsdk` tag, every attribute needs a
field. A mismatch fails at runtime with "Struct defines fields not found in
object" or the reverse, from `FromStruct` in the framework's reflect package.

Use `tfsdk:"-"` for a field the wire has but the schema does not:

```go
ApplyOn *string `json:"applyOn,omitempty" tfsdk:"-"`
```

That is the right shape for a derived or read-only field the write path still
has to send — `body.go` sets it by hand.

## One struct or two

Default to one struct per object, serving both directions. Split only where the
API genuinely differs. On `pb_access_and_data_rule` only `applications` needed
it: the read side returns ids expanded as `{id, name}` and saas `urls` as plain
strings rather than `{url, strictMode}`. `access`, `dataControls`,
`loginControls` and `tracking` round-trip unchanged.

That asymmetry is invisible in `apispec.yml` because `align_read_shapes.py`
rewrites the read schemas. Check cloud-apps' ogen types before deciding.

## Types match the spec, not the wire's convenience

If the spec says `boolean`, the field is `bool` — not `string`, even if some
sample response quoted it. Same for integers. Getting this wrong surfaces much
later as a conversion that silently drops the value.

## Where fixups go

A decode-time fixup is only for a difference in **shape**: the API returns the
same information in a different structure from the one it accepts. It is
behaviour, so it lives in its own file:

- `dlpprofile.go` folds a read-expanded `{id, name}` object back into the id-only
  attribute the schema exposes.
- `shared/entityrefs.go` collapses read-expanded `{id, name}` lists back to ids.

Both follow the same shape:

```go
func (d *DataControls) UnmarshalJSON(b []byte) error {
	type plain DataControls // avoids recursing into this method
	var v plain
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*d = DataControls(v)
	// fixup here
	return nil
}
```

Fix up at the decode boundary, not in `state.go`. State writing should see a
complete struct and do nothing clever, which is what keeps it reflectable.

### Not for normalized values

Do not use a fixup, or copy the configured value over the response in
`state.go`, to hide a value the API **normalizes**. Normalizing means the API
stores something other than what it was sent: `false` comes back absent, `""`
comes back null, `"Example.com"` comes back `"example.com"`. Reject the value
that is not normalized at plan time instead. `implement-resource-validations`
covers how.

## Checklist

- [ ] Every field has both a `json` and a `tfsdk` tag
- [ ] `tfsdk` names checked against the generated schema, not guessed
- [ ] Fields outside the schema tagged `tfsdk:"-"`
- [ ] Scalar types match the spec's declared types
- [ ] Read/write split only where cloud-apps shows a real difference
- [ ] `types.go` contains no functions
- [ ] Fixups only for shape differences; normalized values are rejected by validation
- [ ] A unit test per fixup, going through `json.Unmarshal` — a Go literal never
      calls `UnmarshalJSON`
