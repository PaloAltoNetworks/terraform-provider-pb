// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/float64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
)

// Overrides applied to a generated schema, and why they are needed.
//
// The generated schema is a mechanical translation of the OpenAPI spec and gets
// two things wrong often enough to be worth naming:
//
//  1. Everything optional comes out Optional+Computed. Computed tells Terraform
//     core that the provider owns the value, so removing the attribute from
//     configuration is silently ignored and it can never be cleared. For an
//     attribute nothing server-side assigns, that is simply wrong: [Optional]
//     makes a null config mean what it says.
//
//  2. An attribute the API accepts but never returns — a placement directive,
//     say — must not be Computed either. Left Optional+Computed, an unset one
//     stays unknown after apply and Terraform rejects the result.
//
// A path that does not resolve panics rather than silently doing nothing. A
// silent no-op is how a renamed field in the spec quietly disables an override
// and reintroduces a plan bug; the panic fires on the first schema call, which
// the mandatory schema test in testkit makes immediate.

// Optional drops Computed from each named attribute, so a null configuration
// means null. Paths are dot-separated: "positioning.target.section_id".
func Optional(s *schema.Schema, paths ...string) {
	for _, p := range paths {
		edit(s, p, uncompute)
	}
}

// OptionalTree drops Computed from each named attribute and every attribute
// beneath it. Use for a write-only subtree, where null must mean null at every
// level or the unset descendants stay unknown after apply.
func OptionalTree(s *schema.Schema, paths ...string) {
	for _, p := range paths {
		edit(s, p, func(a schema.Attribute) schema.Attribute {
			return walkAttribute(uncompute(a), uncompute)
		})
	}
}

// UseStateForUnknown attaches the stock type-appropriate UseStateForUnknown plan
// modifier, so a computed attribute keeps its prior value instead of going
// unknown on every plan.
//
// Use it for values the server assigns once and never changes — an id. Do not
// use it for a value the server recomputes: a rule's priority is reassigned
// whenever the rule moves, and pinning it plans a stale value that the apply
// then contradicts ("inconsistent result after apply").
//
// Scalars and collections only. A nested *object* must not get an object-level
// modifier: the generated ValueFromObject is strict about the concrete type it
// receives and panics on the framework's own type (framework #754/#767).
func UseStateForUnknown(s *schema.Schema, paths ...string) {
	for _, p := range paths {
		edit(s, p, useStateForUnknown)
	}
}

func uncompute(a schema.Attribute) schema.Attribute {
	switch v := a.(type) {
	case schema.StringAttribute:
		v.Computed = false
		return v
	case schema.BoolAttribute:
		v.Computed = false
		return v
	case schema.Int64Attribute:
		v.Computed = false
		return v
	case schema.Float64Attribute:
		v.Computed = false
		return v
	case schema.NumberAttribute:
		v.Computed = false
		return v
	case schema.ListAttribute:
		v.Computed = false
		return v
	case schema.SetAttribute:
		v.Computed = false
		return v
	case schema.MapAttribute:
		v.Computed = false
		return v
	case schema.ObjectAttribute:
		v.Computed = false
		return v
	case schema.SingleNestedAttribute:
		v.Computed = false
		return v
	case schema.ListNestedAttribute:
		v.Computed = false
		return v
	case schema.SetNestedAttribute:
		v.Computed = false
		return v
	case schema.MapNestedAttribute:
		v.Computed = false
		return v
	default:
		panic(fmt.Sprintf("core.Optional: unsupported attribute type %T", a))
	}
}

func useStateForUnknown(a schema.Attribute) schema.Attribute {
	switch v := a.(type) {
	case schema.StringAttribute:
		v.PlanModifiers = append(v.PlanModifiers, stringplanmodifier.UseStateForUnknown())
		return v
	case schema.BoolAttribute:
		v.PlanModifiers = append(v.PlanModifiers, boolplanmodifier.UseStateForUnknown())
		return v
	case schema.Int64Attribute:
		v.PlanModifiers = append(v.PlanModifiers, int64planmodifier.UseStateForUnknown())
		return v
	case schema.Float64Attribute:
		v.PlanModifiers = append(v.PlanModifiers, float64planmodifier.UseStateForUnknown())
		return v
	case schema.ListAttribute:
		v.PlanModifiers = append(v.PlanModifiers, listplanmodifier.UseStateForUnknown())
		return v
	case schema.SetAttribute:
		v.PlanModifiers = append(v.PlanModifiers, setplanmodifier.UseStateForUnknown())
		return v
	case schema.MapAttribute:
		v.PlanModifiers = append(v.PlanModifiers, mapplanmodifier.UseStateForUnknown())
		return v
	default:
		panic(fmt.Sprintf("core.UseStateForUnknown: %T is not a scalar or collection attribute. "+
			"Object-level UseStateForUnknown panics on generated nested types; pin the "+
			"scalars inside it instead", a))
	}
}

// walkAttribute applies fn to every attribute nested beneath a, returning a.
func walkAttribute(a schema.Attribute, fn func(schema.Attribute) schema.Attribute) schema.Attribute {
	switch v := a.(type) {
	case schema.SingleNestedAttribute:
		walkMap(v.Attributes, fn)
		return v
	case schema.ListNestedAttribute:
		walkMap(v.NestedObject.Attributes, fn)
		return v
	case schema.SetNestedAttribute:
		walkMap(v.NestedObject.Attributes, fn)
		return v
	case schema.MapNestedAttribute:
		walkMap(v.NestedObject.Attributes, fn)
		return v
	default:
		return a
	}
}

func walkMap(attrs map[string]schema.Attribute, fn func(schema.Attribute) schema.Attribute) {
	for name, a := range attrs {
		attrs[name] = walkAttribute(fn(a), fn)
	}
}

// edit resolves a dot-separated path and replaces the attribute it names.
func edit(s *schema.Schema, dotted string, fn func(schema.Attribute) schema.Attribute) {
	parts := strings.Split(dotted, ".")
	attrs := s.Attributes

	for i, p := range parts[:len(parts)-1] {
		a, ok := attrs[p]
		if !ok {
			panic(fmt.Sprintf("schema override %q: no attribute %q at %q",
				dotted, p, strings.Join(parts[:i+1], ".")))
		}
		next := NestedAttributes(a)
		if next == nil {
			panic(fmt.Sprintf("schema override %q: %q is %T, which has no nested attributes",
				dotted, p, a))
		}
		attrs = next
	}

	name := parts[len(parts)-1]
	a, ok := attrs[name]
	if !ok {
		panic(fmt.Sprintf("schema override %q: no attribute %q", dotted, name))
	}
	attrs[name] = fn(a)
}
