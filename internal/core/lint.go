// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"fmt"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

// Lint reports schema shapes that are legal for the framework but produce plans
// that never converge. It returns one message per problem, sorted, and an empty
// slice for a clean schema.
//
// Every resource's unit tests run this (see testkit.AssertSchema). It costs
// nothing, needs no credentials, and catches in CI the class of bug that
// otherwise shows up as an unexplainable perpetual diff against a live tenant.
func Lint(s schema.Schema) []string {
	var problems []string
	lintAttributes(s.Attributes, "", false, &problems)
	sort.Strings(problems)
	return problems
}

// lintAttributes walks the schema. insideOptional says whether some ancestor is
// optional — i.e. whether this subtree can legitimately be absent.
func lintAttributes(attrs map[string]schema.Attribute, prefix string, insideOptional bool, problems *[]string) {
	for name, a := range attrs {
		path := name
		if prefix != "" {
			path = prefix + "." + name
		}

		switch {
		case a.IsRequired() && insideOptional:
			// Terraform builds the proposed new state by deep-merging config
			// over prior state. A required attribute inside an optional object
			// means the object can never be proposed as absent or empty: the
			// merge always has to produce something for the required child, so
			// the parent is never null and the resource plans a change on
			// every run.
			//
			// The fix is in the spec, not here — see the soften_conditionally_
			// required transform in scripts/transforms. An attribute that is only
			// required *when its parent is present* is not `required` in the
			// OpenAPI sense.
			*problems = append(*problems, fmt.Sprintf(
				"%s is Required inside an Optional ancestor: the ancestor can then never "+
					"plan as absent. Make it Optional (and validate the combination at "+
					"apply) or make the ancestor Required.", path))
		case !a.IsRequired() && !a.IsOptional() && !a.IsComputed():
			*problems = append(*problems, fmt.Sprintf(
				"%s is neither Required, Optional nor Computed", path))
		}

		if nested := NestedAttributes(a); nested != nil {
			// A Computed-only ancestor is server-owned, so a Required child
			// beneath it is not a practitioner-facing contradiction.
			branchOptional := insideOptional || (a.IsOptional() && !a.IsRequired())
			lintAttributes(nested, path, branchOptional, problems)
		}
	}
}

// NestedAttributes returns the attributes nested beneath an attribute, or nil if
// it has none.
func NestedAttributes(a schema.Attribute) map[string]schema.Attribute {
	switch v := a.(type) {
	case schema.SingleNestedAttribute:
		return v.Attributes
	case schema.ListNestedAttribute:
		return v.NestedObject.Attributes
	case schema.SetNestedAttribute:
		return v.NestedObject.Attributes
	case schema.MapNestedAttribute:
		return v.NestedObject.Attributes
	default:
		return nil
	}
}
