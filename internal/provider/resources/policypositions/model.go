// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Hand-written for the same reason schema.go is: positions is not a spec entity
// with CRUD, so there is nothing to generate from.

type Model struct {
	Id         types.String    `tfsdk:"id"`
	PolicyType types.String    `tfsdk:"policy_type"`
	Position   []PositionModel `tfsdk:"position"`
}

// SectionId must never be normalised to "": the API returns null for a
// top-level rule, and conflating them shows a diff on a list nobody edited.
type PositionModel struct {
	Priority  types.Int64  `tfsdk:"priority"`
	Type      types.String `tfsdk:"type"`
	Id        types.String `tfsdk:"id"`
	SectionId types.String `tfsdk:"section_id"`
}

// Items is the declared set in priority order, which is the order the policy
// should end up in. The order the blocks are written in is irrelevant.
func Items(in []PositionModel) []Item {
	out := make([]Item, 0, len(in))
	for _, p := range in {
		out = append(out, Item{
			Priority:  p.Priority.ValueInt64(),
			Type:      p.Type.ValueString(),
			Id:        p.Id.ValueString(),
			SectionId: p.SectionId.ValueString(), // null -> "", meaning top level
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out
}
