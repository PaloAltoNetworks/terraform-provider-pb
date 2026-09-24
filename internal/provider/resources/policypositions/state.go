// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// StateFromAPI folds the live policy into what Terraform already holds.
//
// The subset model lives here. The live policy is filtered down to the ids the
// configuration already declares, and those are returned in the order the API
// reports. Anything else in the policy is dropped on the floor, which is what
// stops an unmanaged rule showing up as drift.
//
// A declared id that has disappeared live is dropped too, so the next plan shows
// it being removed from the list rather than failing the refresh. The apply that
// follows is where the missing id is reported, with a message that names it.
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

// sectionValue maps the API's section reference to state.
//
// Null stays null. A top-level rule comes back with section: null, and the
// configuration omits section_id, which Terraform also holds as null. Mapping
// either onto "" would make state and configuration disagree on every rule at
// top level, and the whole list would show a diff on every plan.
func sectionValue(s *SectionRef) types.String {
	if s == nil || s.Id == "" {
		return types.StringNull()
	}
	return types.StringValue(s.Id)
}

// positionsPath is where the list-level diagnostics attach.
func positionsPath() path.Path { return path.Root("positions") }

func join(in []string) string { return strings.Join(in, "\n  ") }
