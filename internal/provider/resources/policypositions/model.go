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
	Id         types.String   `tfsdk:"id"`
	PolicyType types.String   `tfsdk:"policy_type"`
	Rule       []RuleModel    `tfsdk:"rule"`
	Section    []SectionModel `tfsdk:"section"`
}

type RuleModel struct {
	Priority    types.Int64  `tfsdk:"priority"`
	Id          types.String `tfsdk:"id"`
	Description types.String `tfsdk:"description"`
}

// A rule written inside a section belongs to it. Nothing records that but the
// nesting, which is why there is no section_id.
type SectionModel struct {
	Priority    types.Int64  `tfsdk:"priority"`
	Id          types.String `tfsdk:"id"`
	Rule        []RuleModel  `tfsdk:"rule"`
	Description types.String `tfsdk:"description"`
}

// Items flattens the blocks into priority order, which is the order the policy
// should end up in. Everything downstream works on this flat form, so the
// nesting never reaches the ordering logic.
func Items(m Model) []Item {
	out := make([]Item, 0, len(m.Rule)+len(m.Section))

	for _, r := range m.Rule {
		out = append(out, Item{
			Priority: r.Priority.ValueInt64(),
			Type:     TypeRule,
			Id:       r.Id.ValueString(),
		})
	}
	for _, s := range m.Section {
		out = append(out, Item{
			Priority: s.Priority.ValueInt64(),
			Type:     TypeSection,
			Id:       s.Id.ValueString(),
		})
		for _, r := range s.Rule {
			out = append(out, Item{
				Priority:  r.Priority.ValueInt64(),
				Type:      TypeRule,
				Id:        r.Id.ValueString(),
				SectionId: s.Id.ValueString(),
			})
		}
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out
}
