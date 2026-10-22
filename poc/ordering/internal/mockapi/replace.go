// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import "fmt"

// Extension tier, ExtReplacePolicy: one atomic call that makes a manually
// ordered policy exactly the given tree. Items carrying an ID keep it (so a
// rule's identity survives edits and moves); items without one are created;
// anything not mentioned is deleted.

type RuleSpec struct {
	ID string
	RuleInput
}

type SectionSpec struct {
	ID string
	SectionInput
	Rules []RuleSpec
}

// TreeItem is one top-level entry: exactly one of Rule or Section is set.
type TreeItem struct {
	Rule    *RuleSpec
	Section *SectionSpec
}

func (c *Client) ReplacePolicy(policy string, tree []TreeItem) (Policy, error) {
	var out Policy
	err := c.write(policy, func(s *state) error {
		if err := c.requireExt(ExtReplacePolicy); err != nil {
			return err
		}
		p := s.writable(policy)
		if p.Ordering == OrderingPosition {
			return fmt.Errorf("%w: policy %q orders by position", ErrWrongOrdering, policy)
		}

		existing := map[string]string{} // id -> type
		for _, e := range flatten(p) {
			existing[e.ID] = e.Type
		}
		used := map[string]bool{}
		claim := func(id, typ string) (string, error) {
			if id == "" {
				if typ == TypeSection {
					return newSectionID(), nil
				}
				return newRuleID(), nil
			}
			if got, ok := existing[id]; !ok || got != typ {
				return "", fmt.Errorf("%w: %s %q", ErrNotFound, typ, id)
			}
			if used[id] {
				return "", fmt.Errorf("%w: %q appears more than once", ErrInvalid, id)
			}
			used[id] = true
			return id, nil
		}
		rule := func(spec RuleSpec) (Rule, error) {
			if err := validateRule(spec.RuleInput); err != nil {
				return Rule{}, err
			}
			id, err := claim(spec.ID, TypeRule)
			if err != nil {
				return Rule{}, err
			}
			return Rule{ID: id, Name: spec.Name, Description: spec.Description, Enabled: spec.Enabled, Action: spec.Action}, nil
		}

		items := make([]Item, 0, len(tree))
		for i, t := range tree {
			switch {
			case t.Rule != nil && t.Section == nil:
				r, err := rule(*t.Rule)
				if err != nil {
					return fmt.Errorf("item %d: %w", i+1, err)
				}
				items = append(items, Item{Type: TypeRule, Rule: &r})
			case t.Section != nil && t.Rule == nil:
				if err := validateSection(t.Section.SectionInput); err != nil {
					return fmt.Errorf("item %d: %w", i+1, err)
				}
				id, err := claim(t.Section.ID, TypeSection)
				if err != nil {
					return fmt.Errorf("item %d: %w", i+1, err)
				}
				sec := &Section{ID: id, Name: t.Section.Name, Description: t.Section.Description, Rules: []Rule{}}
				for j, rs := range t.Section.Rules {
					r, err := rule(rs)
					if err != nil {
						return fmt.Errorf("item %d, rule %d: %w", i+1, j+1, err)
					}
					sec.Rules = append(sec.Rules, r)
				}
				items = append(items, Item{Type: TypeSection, Section: sec})
			default:
				return fmt.Errorf("%w: item %d must set exactly one of rule or section", ErrInvalid, i+1)
			}
		}
		p.Items = items
		out = clonePolicy(p)
		return nil
	})
	c.record("ReplacePolicy", policy, tierExtension, err)
	return out, err
}
