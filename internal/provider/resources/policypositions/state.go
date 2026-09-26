// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The subset model: the live policy is filtered to the declared ids, in the
// order the API reports. Anything else is dropped, which is what stops an
// unmanaged rule showing up as drift.
func StateFromAPI(live []PolicyItem, current Model) Model {
	declared := make(map[string]PositionModel, len(current.Positions))
	for _, p := range current.Positions {
		declared[p.Id.ValueString()] = p
	}

	out := current
	out.Positions = make([]PositionModel, 0, len(current.Positions))
	for _, l := range live {
		if _, ok := declared[l.Id]; !ok {
			continue
		}
		out.Positions = append(out.Positions, PositionModel{
			Type:      types.StringValue(l.Type),
			Id:        types.StringValue(l.Id),
			SectionId: sectionValue(l.Section),
		})
	}
	return out
}

// Null stays null: mapping it to "" would make state and configuration disagree
// on every top-level rule.
func sectionValue(s *SectionRef) types.String {
	if s == nil || s.Id == "" {
		return types.StringNull()
	}
	return types.StringValue(s.Id)
}

// positionsPath is where the list-level diagnostics attach.
func positionsPath() path.Path { return path.Root("positions") }

func join(in []string) string { return strings.Join(in, "\n  ") }
