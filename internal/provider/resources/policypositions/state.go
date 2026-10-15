// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// StateFromAPI rebuilds the blocks from the live policy.
//
// The subset model: only the declared ids are kept, so an unmanaged rule never
// shows as drift. Nesting comes from the live policy rather than the
// configuration, so a rule someone moved into a section elsewhere comes back
// nested — the block relocates, which is what that change is.
//
// Priorities are slot labels, not the configured numbers echoed back. The
// declared priorities are the slots; whichever id occupies a slot live gets that
// slot's number. A converged policy writes the configured numbers back
// unchanged, a reordered one comes back with them swapped.
func StateFromAPI(live []PolicyItem, current Model) Model {
	declared := make(map[string]struct{})
	slots := make([]int64, 0)
	for _, it := range Items(current) {
		declared[it.Id] = struct{}{}
		slots = append(slots, it.Priority)
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })

	// Hand out the slots in live order.
	priority := make(map[string]int64, len(slots))
	next := 0
	for _, l := range live {
		if _, ok := declared[l.Id]; !ok || next >= len(slots) {
			continue
		}
		priority[l.Id] = slots[next]
		next++
	}

	ruleDescription, sectionDescription := descriptionsByID(current)

	out := Model{Id: current.Id, PolicyType: current.PolicyType}
	sections := make(map[string]int) // section id -> index in out.Section

	for _, l := range live {
		if _, ok := declared[l.Id]; !ok {
			continue
		}
		entry := RuleModel{
			Priority:    types.Int64Value(priority[l.Id]),
			Id:          types.StringValue(l.Id),
			Description: ruleDescription[l.Id],
		}

		switch {
		case l.Type == TypeSection:
			sections[l.Id] = len(out.Section)
			out.Section = append(out.Section, SectionModel{Priority: entry.Priority, Id: entry.Id, Description: sectionDescription[l.Id]})
		case l.Section != nil:
			// If its section is not managed the rule has nowhere to nest, so it
			// is dropped rather than silently promoted to top level.
			if i, ok := sections[l.Section.Id]; ok {
				out.Section[i].Rule = append(out.Section[i].Rule, entry)
			}
		default:
			out.Rule = append(out.Rule, entry)
		}
	}
	return out
}

// Descriptions are client-side only: carried over by id from the config, and
// null for an id that has none, since a zero types.String is null. Rules nested
// in a section share the rule map with top-level ones.
func descriptionsByID(current Model) (rules, sections map[string]types.String) {
	rules = make(map[string]types.String)
	sections = make(map[string]types.String)
	for _, r := range current.Rule {
		rules[r.Id.ValueString()] = r.Description
	}
	for _, s := range current.Section {
		sections[s.Id.ValueString()] = s.Description
		for _, r := range s.Rule {
			rules[r.Id.ValueString()] = r.Description
		}
	}
	return rules, sections
}

// Diagnostics about the declared set attach here; rule is the block a
// practitioner is most likely to be editing.
func positionsPath() path.Path { return path.Root("rule") }

func join(in []string) string { return strings.Join(in, "\n  ") }
