# Guide: writing object values to state

Generic to `terraform-plugin-framework`, not specific to this provider. Verified against `v1.19.0`, the version in `go.mod`.

Sources:
- https://developer.hashicorp.com/terraform/plugin/framework/handling-data/writing-state
- https://developer.hashicorp.com/terraform/plugin/framework/handling-data/types/object

## Background

Writing a scalar to state is obvious: `newState.Name = types.StringValue("J. Doe")`, then persist. Objects are where it stops being obvious, because there are several ways to build one and the right choice depends on how the object attribute is typed in your model struct.

Two decisions, and they are independent of each other.

**How you persist.** Either replace the whole state from a model struct, or set one attribute at a time:

```go
diags := resp.State.Set(ctx, &newState)                              // whole model
diags := resp.State.SetAttribute(ctx, path.Root("address"), value)   // one attribute
```

`Set` is the usual choice: the compiler checks every assignment to the model, and only the final call can fail.

**How you build the object value.** That is the rest of this page.

## The running example

One resource with an `address` attribute, used by every snippet below.

```go
// The schema.
"address": schema.SingleNestedAttribute{
    Attributes: map[string]schema.Attribute{
        "street": schema.StringAttribute{Optional: true},
        "city":   schema.StringAttribute{Optional: true},
    },
    Optional: true,
},

// Its attribute types. Most constructors below need this map.
var attrTypes = map[string]attr.Type{
    "street": types.StringType,
    "city":   types.StringType,
}
```

## The model field's type decides your options

The `address` attribute can be typed three ways in the model struct, and each has a different construction path.

### 1. The field is `types.Object`

```go
type thingModel struct {
    Address types.Object `tfsdk:"address"`
}
```

Build the value with the attribute types map and one of:

```go
types.ObjectNull(attrTypes)     // absent
types.ObjectUnknown(attrTypes)  // plan-time only, see the rules below

obj, diags := types.ObjectValue(attrTypes, map[string]attr.Value{
    "street": types.StringValue("1 Main"),
    "city":   types.StringValue("Austin"),
})

// Same as ObjectValue but panics instead of returning diagnostics — tests only.
types.ObjectValueMust(attrTypes, map[string]attr.Value{
    "street": types.StringValue("1 Main"),
    "city":   types.StringValue("Austin"),
})

// Reflection: no per-attribute mapping code. The third argument is a struct
// you write — here, the one your API client decodes a response into. It is
// not generated and not a framework type; it just needs a tfsdk tag per field.
type apiAddress struct {
    Street string  `json:"street" tfsdk:"street"`
    City   *string `json:"city,omitempty" tfsdk:"city"`  // nil persists as null
}

reflected, diags := types.ObjectValueFrom(ctx, attrTypes, apiAddress{Street: "1 Main"})
// -> {"street":"1 Main","city":null}
```

`ObjectValueFrom`'s third argument is any struct whose every field carries a `tfsdk` tag. Fields may be framework types (`types.String`) or plain Go types (`string`, `*string`, `[]string`). Pass a pointer and a nil becomes a null object — which is how optional sub-objects get handled without writing a nil branch per field. The docs recommend framework types in these structs, because a plain `*string` cannot represent unknown.

### 2. The field is a nested Go struct

Skip object construction entirely. `Set` reflects the whole tree in one call — nested structs, slices of structs for list and set attributes, maps:

```go
type addressModel struct {
    Street types.String `tfsdk:"street"`
    City   types.String `tfsdk:"city"`
}

type thingModel struct {
    Name      types.String   `tfsdk:"name"`
    Address   addressModel   `tfsdk:"address"`
    Shipping  *addressModel  `tfsdk:"shipping"`   // nil persists as a null object
    Warehouse []addressModel `tfsdk:"warehouse"`  // list of objects; nil persists as a null list
}

state := thingModel{
    Name: types.StringValue("J. Doe"),
    Address: addressModel{
        Street: types.StringValue("1 Main"),
        City:   types.StringValue("Austin"),
    },
    Shipping: nil,
    Warehouse: []addressModel{
        {Street: types.StringValue("2 Dock"), City: types.StringValue("Reno")},
    },
}

diags := resp.State.Set(ctx, &state)
```

One call writes `name`, the `address` object, a null `shipping`, and the `warehouse` list of objects. Simplest option, and the one the docs lead with. The tradeoff: you can express "this field is unknown" but not "this whole sub-object is unknown", since a Go struct has no way to carry that state — for `shipping` above you get null or a populated object, never unknown.

### 3. The field is a custom `ObjectValuable` type

**Not covered by the docs page above.** Sections 1 and 2 follow it directly; this one does not. The object types page only gestures at custom types in its "Extending" section and links away, and says nothing about what code generation produces or how to populate it. Everything below comes from reading the generated code and the framework source, and was checked by running it — treat it accordingly, and re-check after a framework or generator upgrade.

For the `address` attribute, `tfplugingen-framework` emits a pair of types named after it — `AddressType` (the `attr.Type`) and `AddressValue` (the `attr.Value`) — plus constructors:

```go
// Generated, roughly:
type AddressValue struct {
    Street basetypes.StringValue `tfsdk:"street"`
    City   basetypes.StringValue `tfsdk:"city"`
    state  attr.ValueState       // unexported: null, unknown, or known
}

func NewAddressValue(map[string]attr.Type, map[string]attr.Value) (AddressValue, diag.Diagnostics)
func NewAddressValueNull() AddressValue
func NewAddressValueUnknown() AddressValue
func (v AddressValue) AttributeTypes(context.Context) map[string]attr.Type

// And the model field is that type, not types.Object:
type thingModel struct {
    Address AddressValue `tfsdk:"address"`
}
```

The unexported `state` field is the reason this category exists at all: it is what lets the whole object be null or unknown, which a plain struct cannot express. Build it with its own constructors:

```go
attrTypes := AddressValue{}.AttributeTypes(ctx)  // same map as above, from the generated type

v, diags := NewAddressValue(attrTypes, map[string]attr.Value{
    "street": types.StringValue("1 Main"),
    "city":   types.StringValue("Austin"),
})

NewAddressValueNull()     // absent
NewAddressValueUnknown()  // plan-time only
```

That is the whole documented story: build the value, assign it to the model field, call `Set`. The rest of this section is an optimisation, not a requirement.

Writing that attribute map by hand gets old fast on a deep schema. To skip it, reflect a plain tfsdk-tagged struct into an ordinary `types.Object` — which is exactly the documented `ObjectValueFrom` usage from section 1 — and then convert that object into the generated type:

```go
// The same plain, tfsdk-tagged struct from section 1 — yours, not generated.
type apiAddress struct {
    Street string  `json:"street" tfsdk:"street"`
    City   *string `json:"city,omitempty" tfsdk:"city"`
}

obj, diags := types.ObjectValueFrom(ctx, attrTypes, apiAddress{Street: "1 Main"})
bridged, diags := NewAddressValue(attrTypes, obj.Attributes())
```

The second line is the only undocumented piece, and there is a framework-level equivalent if you prefer one: `ValueFromObject(context.Context, ObjectValue) (ObjectValuable, diag.Diagnostics)` is part of the `basetypes.ObjectTypable` interface, so `AddressType{}.ValueFromObject(ctx, obj)` performs the same conversion through public framework API. It returns the interface rather than the concrete type, so it needs a type assertion before it can go in the model field; `NewAddressValue` returns `AddressValue` directly, which is why it is the shorter route.

**Reflection does not work directly on `AddressValue`.** `reflect.FromValue` checks `val.(attr.Value)` at `internal/reflect/outof.go:25`, before it ever looks at the Go kind. `AddressValue` has the `attr.Value` method set, so it takes that branch, `FromAttributeValue` hands it straight back unchanged, and the `tfsdk` tags on it are never read. Passing one to `ObjectValueFrom` produces an "Unable to Convert Object Value" diagnostic. That is why the bridge above reflects `apiAddress` — a plain struct with no methods — rather than `AddressValue`.

The corollary: a struct literal like `AddressValue{Street: types.StringValue("1 Main")}` leaves `state` at its zero value, which is `attr.ValueStateNull`. Every field you set is discarded and the object persists as null, with no error. Always go through the constructors.

## Collections of objects

The same three families, one level up:

```go
elemType := types.ObjectType{AttrTypes: attrTypes}

types.ListNull(elemType)

list, diags := types.ListValue(elemType, []attr.Value{
    types.ObjectValueMust(attrTypes, map[string]attr.Value{
        "street": types.StringValue("1 Main"),
        "city":   types.StringValue("Austin"),
    }),
})

// Again the plain tfsdk-tagged struct, this time a slice of them.
type apiAddress struct {
    Street string  `json:"street" tfsdk:"street"`
    City   *string `json:"city,omitempty" tfsdk:"city"`
}

reflectedList, diags := types.ListValueFrom(ctx, elemType, []apiAddress{
    {Street: "1 Main"},
    {Street: "2 Dock"},
})
```

`types.SetValueFrom` and `types.MapValueFrom` behave the same way. A nil slice gives a null list; an empty non-nil slice gives an empty list, and those are different values to Terraform.

## Rules that apply regardless

**An object must supply every attribute in its type.** Partial maps are an error. Only the object as a whole can be null or unknown — there is no "object with some attributes missing".

**Struct tags must match the attribute set exactly, in both directions.** Every exported field needs a `tfsdk` tag, every attribute needs a field, no duplicates. Use `tfsdk:"-"` to exclude a field deliberately. Embedded structs are supported and their fields are promoted, but not embedded by pointer. The check lives in `FromStruct` (`internal/reflect/struct.go:178`) and reports "Struct defines fields not found in object" or "Object defines fields not found in struct"; the tag itself is read at `internal/reflect/helpers.go:82`.

**Final state must be fully known.** `ObjectUnknown` and unknown leaves are legal in a plan, but if one survives into state the apply fails with "value is unknown after apply".

**`SetAttribute` rejects untyped `nil`.** Pass a typed nil such as `(*string)(nil)`, or a null value such as `types.StringNull()`.

## Which to pick

Nested Go structs plus a single `Set` is the default; reach for anything else only when you need what it adds. Use `types.Object` with explicit `ObjectValue` when attributes come from unrelated sources and there is no natural struct to mirror. Use `ObjectValueFrom` when you already have a Go struct holding the data — an API response type, for instance — since tagging it means no per-attribute mapping code at all. Use the generated constructors when codegen owns the type and you have no choice.
