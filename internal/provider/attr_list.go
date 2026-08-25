// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// objectList builds a list of objects, taking the element type from the parent's
// declared attribute types instead of naming a generated package.
//
// Why this exists: the generator emits a separate package per resource and data
// source, so the same entity has several identical copies of every type —
// resource_device_group.BrandsValue, datasource_device_group.BrandsValue and
// datasource_device_groups.BrandsValue are three distinct Go types with the same
// fields. Code that writes gen.NewBrandsValue(...) is therefore pinned to one
// package and has to be copied for the others.
//
// The parent already knows the right type: attrTypes["brands"] is a
// types.ListType whose ElemType is whichever BrandsType belongs to this package.
// Reading it from there lets one conversion serve all of them.
//
// Callers build plain rows and pass them:
//
//	rows := make([]map[string]attr.Value, 0, len(b.Brands))
//	for _, br := range b.Brands {
//	    rows = append(rows, map[string]attr.Value{"brand": ..., "min_version": ...})
//	}
//	brands := objectList(ctx, attrTypes["brands"], rows, diags)
//
// A nil rows gives a null list, which is how an absent field is represented;
// an empty non-nil rows gives an empty list.
func objectList(ctx context.Context, listType attr.Type, rows []map[string]attr.Value, diags *diag.Diagnostics) attr.Value {
	collection, ok := listType.(attr.TypeWithElementType)
	if !ok {
		diags.AddError(
			"Unexpected schema type",
			fmt.Sprintf("expected a list type, got %s; this is a provider bug", listType),
		)
		return types.ListNull(types.StringType)
	}
	elemType := collection.ElementType()

	if rows == nil {
		return types.ListNull(elemType)
	}

	// The element type is a generated wrapper around an object. Building a plain
	// object and converting is what lets this stay package-agnostic.
	object, ok := elemType.(basetypes.ObjectTypable)
	if !ok {
		diags.AddError(
			"Unexpected schema type",
			fmt.Sprintf("list elements are %s, which is not an object; this is a provider bug", elemType),
		)
		return types.ListNull(elemType)
	}
	withAttrs, ok := elemType.(attr.TypeWithAttributeTypes)
	if !ok {
		diags.AddError(
			"Unexpected schema type",
			fmt.Sprintf("list elements are %s, which has no attribute types; this is a provider bug", elemType),
		)
		return types.ListNull(elemType)
	}
	attrTypes := withAttrs.AttributeTypes()

	elems := make([]attr.Value, 0, len(rows))
	for _, row := range rows {
		plain, d := types.ObjectValue(attrTypes, row)
		diags.Append(d...)
		if d.HasError() {
			continue
		}
		value, d := object.ValueFromObject(ctx, plain)
		diags.Append(d...)
		if d.HasError() {
			continue
		}
		elems = append(elems, value)
	}

	list, d := types.ListValue(elemType, elems)
	diags.Append(d...)
	return list
}

// childTypes returns the attribute types of a nested object, read from the
// parent's declared types. Same purpose as objectList: it lets a conversion name
// the attribute rather than the generated package it happens to live in.
func childTypes(parent map[string]attr.Type, name string) map[string]attr.Type {
	object, ok := parent[name].(attr.TypeWithAttributeTypes)
	if !ok {
		// A caller naming an attribute that is not a nested object is a bug in
		// the conversion, not something a practitioner can cause. An empty map
		// makes the resulting ObjectValue fail loudly with the attribute name.
		return map[string]attr.Type{}
	}
	return object.AttributeTypes()
}

// elementTypes returns the attribute types of the objects in a list attribute,
// read from the parent's declared types.
//
// childTypes is for a nested object; this is for the elements of a nested list.
// Reaching for the wrong one yields an empty map and an "Extra Object Attribute
// Value" error naming the fields that had nowhere to go.
func elementTypes(parent map[string]attr.Type, name string) map[string]attr.Type {
	collection, ok := parent[name].(attr.TypeWithElementType)
	if !ok {
		return map[string]attr.Type{}
	}
	object, ok := collection.ElementType().(attr.TypeWithAttributeTypes)
	if !ok {
		return map[string]attr.Type{}
	}
	return object.AttributeTypes()
}
