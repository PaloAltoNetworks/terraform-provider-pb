// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import "github.com/hashicorp/terraform-plugin-framework/types"

// Hand-written for the same reason schema.go is: positions is not a spec entity
// with CRUD, so there is nothing to generate from.

type Model struct {
	Id         types.String    `tfsdk:"id"`
	PolicyType types.String    `tfsdk:"policy_type"`
	Positions  []PositionModel `tfsdk:"positions"`
}

// SectionId must never be normalised to "": the API returns null for a
// top-level rule, and conflating them shows a diff on a list nobody edited.
type PositionModel struct {
	Type      types.String `tfsdk:"type"`
	Id        types.String `tfsdk:"id"`
	SectionId types.String `tfsdk:"section_id"`
}

// Items converts the declared list into the plain form moves.go works with.
func Items(in []PositionModel) []Item {
	out := make([]Item, 0, len(in))
	for _, p := range in {
		out = append(out, Item{
			Type:      p.Type.ValueString(),
			Id:        p.Id.ValueString(),
			SectionId: p.SectionId.ValueString(), // null -> "", meaning top level
		})
	}
	return out
}
