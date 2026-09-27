// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The subset model: the live policy is filtered to the declared ids. Anything
// else is dropped, which is what stops an unmanaged rule showing up as drift.
//
// Priorities are slot labels, not the practitioner's numbers echoed back. The
// declared priorities are the slots; whichever id actually occupies a slot live
// gets that slot's number. A converged policy therefore writes the configured
// numbers back unchanged, and a rule someone reordered elsewhere comes back
// carrying a different one — which is the diff.
//
// Block order is preserved from current, so only the priority values move in a
// plan and the id stays put as an anchor.
func StateFromAPI(live []PolicyItem, current Model) Model {
	declared := make(map[string]struct{}, len(current.Position))
	slots := make([]int64, 0, len(current.Position))
	for _, p := range current.Position {
		declared[p.Id.ValueString()] = struct{}{}
		slots = append(slots, p.Priority.ValueInt64())
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })

	// Walk the live policy and hand out the slots in order.
	assigned := make(map[string]int64, len(slots))
	next := 0
	for _, l := range live {
		if _, ok := declared[l.Id]; !ok || next >= len(slots) {
			continue
		}
		assigned[l.Id] = slots[next]
		next++
	}

	section := make(map[string]types.String, len(live))
	for _, l := range live {
		section[l.Id] = sectionValue(l.Section)
	}

	out := current
	out.Position = make([]PositionModel, 0, len(current.Position))
	for _, p := range current.Position {
		id := p.Id.ValueString()
		priority, live := assigned[id]
		if !live { // gone from the policy: drop it, the apply reports it by name
			continue
		}
		out.Position = append(out.Position, PositionModel{
			Priority:  types.Int64Value(priority),
			Type:      p.Type,
			Id:        p.Id,
			SectionId: section[id],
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
