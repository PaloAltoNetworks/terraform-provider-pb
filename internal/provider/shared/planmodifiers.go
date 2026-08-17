// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
)

// AttachUseStateForUnknown appends the stock, type-appropriate UseStateForUnknown
// plan modifier to exactly one attribute, identified by a dot-separated path.
// It touches only that attribute — no recursion — so each resource opts in per
// attribute. Unknown paths are a no-op.
//
// Use for computed scalars (and scalar lists). Nested computed objects should NOT
// get object-level modifiers — they crash the generated strict ValueFromObject.
func AttachUseStateForUnknown(s *schema.Schema, dotted string) {
	parts := strings.Split(dotted, ".")
	attrs := s.Attributes
	// Walk into nested objects to reach the map holding the final attribute.
	for _, p := range parts[:len(parts)-1] {
		nested, ok := attrs[p].(schema.SingleNestedAttribute)
		if !ok {
			return
		}
		attrs = nested.Attributes
	}
	name := parts[len(parts)-1]
	switch v := attrs[name].(type) {
	case schema.StringAttribute:
		v.PlanModifiers = append(v.PlanModifiers, stringplanmodifier.UseStateForUnknown())
		attrs[name] = v
	case schema.BoolAttribute:
		v.PlanModifiers = append(v.PlanModifiers, boolplanmodifier.UseStateForUnknown())
		attrs[name] = v
	case schema.Int64Attribute:
		v.PlanModifiers = append(v.PlanModifiers, int64planmodifier.UseStateForUnknown())
		attrs[name] = v
	case schema.ListAttribute:
		v.PlanModifiers = append(v.PlanModifiers, listplanmodifier.UseStateForUnknown())
		attrs[name] = v
	}
}
