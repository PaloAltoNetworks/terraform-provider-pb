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

// lintAttributes walks the schema. insideComputedOptional says whether some
// ancestor is Optional *and* Computed — the only shape the trap below needs.
func lintAttributes(attrs map[string]schema.Attribute, prefix string, insideComputedOptional bool, problems *[]string) {
	for name, a := range attrs {
		path := name
		if prefix != "" {
			path = prefix + "." + name
		}

		switch {
		case a.IsRequired() && insideComputedOptional:
			// The ancestor is Optional+Computed, so the practitioner may leave it
			// null and the server fills it in. On the next plan objchange sees a
			// prior value holding a non-null attribute that is not Computed —
			// this one — and concludes the practitioner deleted a configured
			// object, so it proposes null. That differs from prior, which is what
			// triggers MarkComputedNilsAsUnknown across the whole resource.
			// See wiki/framework-constraints/optional-value-not-computable.md.
			//
			// A plain Optional ancestor is not affected: left null it stays null,
			// so there is no server-written prior value to misread.
			//
			// The fix is in the spec, not here — see the soften_conditionally_
			// required transform in scripts/transforms. An attribute that is only
			// required *when its parent is present* is not `required` in the
			// OpenAPI sense.
			*problems = append(*problems, fmt.Sprintf(
				"%s is Required inside an Optional+Computed ancestor: once the server "+
					"fills the ancestor in, every plan proposes it as deleted. Make it "+
					"Optional, or make the ancestor Required.", path))
		case !a.IsRequired() && !a.IsOptional() && !a.IsComputed():
			*problems = append(*problems, fmt.Sprintf(
				"%s is neither Required, Optional nor Computed", path))
		}

		if nested := NestedAttributes(a); nested != nil {
			// Only Optional+Computed matters. Computed-only is server-owned, and
			// plain Optional never gets a server-written prior value.
			branch := insideComputedOptional || (a.IsOptional() && a.IsComputed())
			lintAttributes(nested, path, branch, problems)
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
