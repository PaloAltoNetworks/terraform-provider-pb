// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/float64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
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

// RejectEmpty rejects "" on a string and [] on a list or set, for attributes the
// API stores as unset when sent empty. Without it the apply fails with "was
// cty.StringVal(""), but now null".
func RejectEmpty(s *schema.Schema, paths ...string) {
	for _, p := range paths {
		edit(s, p, func(a schema.Attribute) schema.Attribute {
			switch v := a.(type) {
			case schema.StringAttribute:
				v.Validators = append(v.Validators, notNormalized{})
				return v
			case schema.ListAttribute:
				v.Validators = append(v.Validators, notNormalized{})
				return v
			case schema.SetAttribute:
				v.Validators = append(v.Validators, notNormalized{})
				return v
			default:
				panic(fmt.Sprintf("core.RejectEmpty %q: unsupported attribute type %T", p, a))
			}
		})
	}
}

// RejectFalse rejects false on a boolean the API stores as unset when sent
// false. It also drops Computed and any default: the server never fills the
// value in, and a false default would plan the very value being rejected.
func RejectFalse(s *schema.Schema, paths ...string) {
	for _, p := range paths {
		edit(s, p, func(a schema.Attribute) schema.Attribute {
			v, ok := a.(schema.BoolAttribute)
			if !ok {
				panic(fmt.Sprintf("core.RejectFalse %q: %T is not a bool attribute", p, a))
			}
			v.Computed = false
			v.Default = nil
			v.Validators = append(v.Validators, notNormalized{})
			return v
		})
	}
}

// RejectUntrimmed rejects a string with leading or trailing whitespace, for
// attributes the API stores trimmed.
func RejectUntrimmed(s *schema.Schema, paths ...string) {
	for _, p := range paths {
		edit(s, p, func(a schema.Attribute) schema.Attribute {
			v, ok := a.(schema.StringAttribute)
			if !ok {
				panic(fmt.Sprintf("core.RejectUntrimmed %q: %T is not a string attribute", p, a))
			}
			v.Validators = append(v.Validators, untrimmed{})
			return v
		})
	}
}

// NoDefault removes a bool's default, for a value the server fills in
// differently depending on the rest of the object, so no static default is right.
func NoDefault(s *schema.Schema, paths ...string) {
	for _, p := range paths {
		edit(s, p, func(a schema.Attribute) schema.Attribute {
			v, ok := a.(schema.BoolAttribute)
			if !ok {
				panic(fmt.Sprintf("core.NoDefault %q: %T is not a bool attribute", p, a))
			}
			v.Default = nil
			return v
		})
	}
}

type notNormalized struct{}

func (notNormalized) Description(context.Context) string {
	return "must not be a value the API stores as unset; omit the attribute instead"
}

func (v notNormalized) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (notNormalized) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if !req.ConfigValue.IsNull() && !req.ConfigValue.IsUnknown() && req.ConfigValue.ValueString() == "" {
		notNormalizedError(&resp.Diagnostics, req.Path, `""`)
	}
}

func (notNormalized) ValidateList(_ context.Context, req validator.ListRequest, resp *validator.ListResponse) {
	if !req.ConfigValue.IsNull() && !req.ConfigValue.IsUnknown() && len(req.ConfigValue.Elements()) == 0 {
		notNormalizedError(&resp.Diagnostics, req.Path, "[]")
	}
}

func (notNormalized) ValidateSet(_ context.Context, req validator.SetRequest, resp *validator.SetResponse) {
	if !req.ConfigValue.IsNull() && !req.ConfigValue.IsUnknown() && len(req.ConfigValue.Elements()) == 0 {
		notNormalizedError(&resp.Diagnostics, req.Path, "[]")
	}
}

func (notNormalized) ValidateBool(_ context.Context, req validator.BoolRequest, resp *validator.BoolResponse) {
	if !req.ConfigValue.IsNull() && !req.ConfigValue.IsUnknown() && !req.ConfigValue.ValueBool() {
		notNormalizedError(&resp.Diagnostics, req.Path, "false")
	}
}

type untrimmed struct{}

func (untrimmed) Description(context.Context) string {
	return "must not have leading or trailing whitespace"
}

func (v untrimmed) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (untrimmed) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	raw := req.ConfigValue.ValueString()
	if trimmed := strings.TrimSpace(raw); trimmed != raw {
		resp.Diagnostics.AddAttributeError(req.Path, "Value stored trimmed",
			fmt.Sprintf("The API stores %s without leading or trailing whitespace, so it would not match "+
				"this configuration after apply. Use %q.", req.Path, trimmed))
	}
}

func notNormalizedError(diags *diag.Diagnostics, at path.Path, value string) {
	diags.AddAttributeError(at, "Value stored as unset",
		fmt.Sprintf("The API stores %s = %s as unset, so it would not match this configuration after apply. "+
			"Remove %s to get the same result.", at, value, at))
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
