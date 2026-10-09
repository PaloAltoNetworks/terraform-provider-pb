// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// The helpers here build state values by reading the attribute types out of the
// schema rather than naming a generated package.
//
// Why that is worth doing: the generator emits a package per resource and per
// data source, so resource_sign_in_rule.ScopeValue and
// datasource_sign_in_rule.ScopeValue are unrelated Go types with identical
// fields. A conversion written as gen.NewScopeValue(...) is pinned to one
// package and must be copied for the others. The parent already knows the right
// type — attrTypes["scope"] *is* whichever ScopeType belongs to this package —
// so taking it from there lets one conversion serve all of them.
//
// The rule of thumb: a resource's own body/state conversions may name their
// generated package freely, because they only ever run in one. Anything shared
// across a resource and its data sources (scope, section, a rule row) goes
// through these.

// AttrsOf returns the attribute types of an object type. It returns nil for
// anything that is not an object.
func AttrsOf(t attr.Type) map[string]attr.Type {
	object, ok := t.(attr.TypeWithAttributeTypes)
	if !ok {
		return nil
	}
	return object.AttributeTypes()
}

// NestedAttrs returns the attribute types of a nested object, read from its
// parent's declared types.
//
// A name that is not a nested object yields an empty map, which surfaces as an
// "Extra Object Attribute Value" error listing the fields that had nowhere to
// go — a loud provider bug rather than a silently dropped attribute.
func NestedAttrs(parent map[string]attr.Type, name string) map[string]attr.Type {
	return AttrsOf(parent[name])
}

// ElemAttrs returns the attribute types of the objects in a nested list.
// NestedAttrs is for a single nested object; this is for list elements.
func ElemAttrs(parent map[string]attr.Type, name string) map[string]attr.Type {
	collection, ok := parent[name].(attr.TypeWithElementType)
	if !ok {
		return nil
	}
	return AttrsOf(collection.ElementType())
}

// NewObject builds a value of the declared object type from plain attributes.
//
// declared is normally parent[name] — a generated wrapper type such as
// ScopeType. Building a plain object first and converting through
// ValueFromObject is what keeps this package-agnostic.
func NewObject(ctx context.Context, declared attr.Type, attrs map[string]attr.Value, diags *diag.Diagnostics) attr.Value {
	object, ok := declared.(basetypes.ObjectTypable)
	if !ok {
		diags.AddError(
			"Unexpected schema type",
			fmt.Sprintf("expected an object type, got %s; this is a provider bug", declared),
		)
		return types.ObjectNull(nil)
	}
	attrTypes := AttrsOf(declared)

	plain, d := types.ObjectValue(attrTypes, attrs)
	diags.Append(d...)
	if d.HasError() {
		return types.ObjectNull(attrTypes)
	}
	value, d := object.ValueFromObject(ctx, plain)
	diags.Append(d...)
	if d.HasError() {
		return types.ObjectNull(attrTypes)
	}
	return value
}

// NewObjectList builds a list of objects, taking the element type from the
// parent's declared types.
//
// A nil rows gives a null list, which is how an absent field is represented; an
// empty non-nil rows gives an empty list. The distinction matters: null and []
// are different values to Terraform, and returning one where the config has the
// other plans a permanent diff.
func NewObjectList(ctx context.Context, declared attr.Type, rows []map[string]attr.Value, diags *diag.Diagnostics) attr.Value {
	collection, ok := declared.(attr.TypeWithElementType)
	if !ok {
		diags.AddError(
			"Unexpected schema type",
			fmt.Sprintf("expected a list type, got %s; this is a provider bug", declared),
		)
		return types.ListNull(types.StringType)
	}
	elemType := collection.ElementType()

	if rows == nil {
		return types.ListNull(elemType)
	}

	elems := make([]attr.Value, 0, len(rows))
	for _, row := range rows {
		value := NewObject(ctx, elemType, row, diags)
		if diags.HasError() {
			continue
		}
		elems = append(elems, value)
	}

	list, d := types.ListValue(elemType, elems)
	diags.Append(d...)
	return list
}

// StringList converts a slice of strings to a list value. A nil slice gives a
// null list; an empty non-nil slice gives an empty list.
func StringList(values []string) types.List {
	if values == nil {
		return types.ListNull(types.StringType)
	}
	elems := make([]attr.Value, 0, len(values))
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}
	// types.ListValueMust is safe here: every element is a StringValue.
	return types.ListValueMust(types.StringType, elems)
}

// StringsFrom reads a list attribute into a plain slice. A null or unknown list
// gives nil, which callers treat as "not set" rather than "set to empty".
// StringSet is StringList for an unordered attribute. A nil slice is null,
// not empty: the API omitting a dimension is not the same as it returning none.
func StringSet(values []string) types.Set {
	if values == nil {
		return types.SetNull(types.StringType)
	}
	elems := make([]attr.Value, 0, len(values))
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}
	return types.SetValueMust(types.StringType, elems)
}

// StringsFromSet is StringsFrom for a set.
func StringsFromSet(ctx context.Context, set types.Set, diags *diag.Diagnostics) []string {
	if set.IsNull() || set.IsUnknown() {
		return nil
	}
	var out []string
	diags.Append(set.ElementsAs(ctx, &out, false)...)
	return out
}

func StringsFrom(ctx context.Context, list types.List, diags *diag.Diagnostics) []string {
	if list.IsNull() || list.IsUnknown() {
		return nil
	}
	var out []string
	diags.Append(list.ElementsAs(ctx, &out, false)...)
	return out
}

// OptionalString returns a pointer to the value, or nil when the attribute is
// null or unknown. Unknown means the practitioner did not configure it, so the
// field is omitted from the payload rather than sent as null.
func OptionalString(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	s := v.ValueString()
	return &s
}

// OptionalBool is OptionalString for booleans. The pointer is what distinguishes
// "not set" from "set to false".
func OptionalBool(v types.Bool) *bool {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	b := v.ValueBool()
	return &b
}

// OptionalInt64 is OptionalString for integers.
func OptionalInt64(v types.Int64) *int64 {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	i := v.ValueInt64()
	return &i
}

// StringOrNull maps an API string to state, treating "" as null.
//
// Several endpoints return an unset optional string as "" rather than omitting
// it. Mapped straight through, an unconfigured (null) attribute would plan as a
// change to "" on every run.
func StringOrNull(s *string) types.String {
	if s == nil || *s == "" {
		return types.StringNull()
	}
	return types.StringValue(*s)
}
