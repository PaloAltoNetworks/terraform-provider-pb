// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

// OutOfBand returns the standalone rules and the sections that are live but not in items.
func OutOfBand(items []ItemModel, live []PolicyItem) (rules []PolicyItem, sections []PolicyItem) {
	declared := map[string]bool{}
	for _, it := range items {
		declared[it.Id.ValueString()] = true
	}

	for _, l := range live {
		if declared[l.Id] || l.IsBaseline {
			continue
		}
		if l.Type == TypeSection {
			sections = append(sections, l)
			continue
		}
		if l.Section == nil {
			rules = append(rules, l)
		}
	}
	return rules, sections
}

// BodyFromPlan lists items in order, fills each section with its live rules,
// and puts the baseline rule last, where the API requires it.
func BodyFromPlan(items []ItemModel, live []PolicyItem) Body {
	declared := map[string]bool{}
	for _, it := range items {
		declared[it.Id.ValueString()] = true
	}

	body := Body{Positions: []Position{}}
	for _, it := range items {
		id := it.Id.ValueString()

		if it.Type.ValueString() == "rule" {
			body.Positions = append(body.Positions, Position{Type: TypeRule, Id: id})
			continue
		}

		body.Positions = append(body.Positions, Position{Type: TypeSection, Id: id})
		for _, l := range live {
			// A declared rule is standalone in this policy even if it is still live inside the section.
			if l.Type != TypeRule || l.Section == nil || l.Section.Id != id || declared[l.Id] {
				continue
			}
			sectionId := id
			body.Positions = append(body.Positions, Position{Type: TypeRule, Id: l.Id, SectionId: &sectionId})
		}
	}

	for _, l := range live {
		if l.IsBaseline {
			body.Positions = append(body.Positions, Position{Type: TypeRule, Id: l.Id})
		}
	}
	return body
}

// Converged reports whether the live policy is already in the order body asks for.
func Converged(body Body, live []PolicyItem) bool {
	if len(body.Positions) != len(live) {
		return false
	}
	for i, p := range body.Positions {
		l := live[i]
		if p.Type != l.Type || p.Id != l.Id {
			return false
		}
		if p.SectionId == nil && l.Section != nil {
			return false
		}
		if p.SectionId != nil && (l.Section == nil || l.Section.Id != *p.SectionId) {
			return false
		}
	}
	return true
}
