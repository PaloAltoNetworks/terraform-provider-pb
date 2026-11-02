// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import "fmt"

func (c *Client) GetRule(policy, id string) (Item, error) {
	var out Item
	err := c.read(func(s *state) error {
		p := s.policy(policy)
		i := p.ruleIndex(id)
		if i < 0 {
			return fmt.Errorf("%w: rule %q", ErrNotFound, id)
		}
		out = p.Items[i]
		return nil
	})
	c.record("GetRule", policy, err)
	return out, err
}

func (c *Client) GetSection(policy, id string) (Item, error) {
	var out Item
	err := c.read(func(s *state) error {
		p := s.policy(policy)
		i := p.sectionIndex(id)
		if i < 0 {
			return fmt.Errorf("%w: section %q", ErrNotFound, id)
		}
		out = p.Items[i]
		return nil
	})
	c.record("GetSection", policy, err)
	return out, err
}

// CreateRule adds a rule at the end of its container: the end of the policy for
// sectionID "", else right after the last rule of that section. Creating never
// reorders anything else; ReorderPolicy and ReorderSection do that.
func (c *Client) CreateRule(policy string, in RuleInput, sectionID string) (Item, error) {
	var out Item
	err := c.write(policy, func(s *state) error {
		if err := validateRule(in); err != nil {
			return err
		}
		p := s.writable(policy)
		at := len(p.Items)
		if sectionID != "" {
			si := p.sectionIndex(sectionID)
			if si < 0 {
				return fmt.Errorf("%w: section %q", ErrNotFound, sectionID)
			}
			at = p.sectionEnd(si)
		}
		enabled := in.Enabled
		out = Item{Type: TypeRule, ID: newRuleID(), Position: at, Description: in.Description,
			SectionID: sectionID, Enabled: &enabled, Action: in.Action}
		p.insertAt(at, out)
		return nil
	})
	c.record("CreateRule", policy, err)
	return out, err
}

func (c *Client) UpdateRule(policy, id string, in RuleInput) (Item, error) {
	var out Item
	err := c.write(policy, func(s *state) error {
		if err := validateRule(in); err != nil {
			return err
		}
		p := s.writable(policy)
		i := p.ruleIndex(id)
		if i < 0 {
			return fmt.Errorf("%w: rule %q", ErrNotFound, id)
		}
		enabled := in.Enabled
		p.Items[i].Description, p.Items[i].Enabled, p.Items[i].Action = in.Description, &enabled, in.Action
		out = p.Items[i]
		return nil
	})
	c.record("UpdateRule", policy, err)
	return out, err
}

func (c *Client) DeleteRule(policy, id string) error {
	err := c.write(policy, func(s *state) error {
		p := s.writable(policy)
		i := p.ruleIndex(id)
		if i < 0 {
			return fmt.Errorf("%w: rule %q", ErrNotFound, id)
		}
		p.removeAt(i)
		return nil
	})
	c.record("DeleteRule", policy, err)
	return err
}

// CreateSection adds an empty section at the end of the policy.
func (c *Client) CreateSection(policy string, in SectionInput) (Item, error) {
	var out Item
	err := c.write(policy, func(s *state) error {
		if err := validateSection(in); err != nil {
			return err
		}
		p := s.writable(policy)
		out = Item{Type: TypeSection, ID: newSectionID(), Position: len(p.Items), Description: in.Description}
		p.insertAt(len(p.Items), out)
		return nil
	})
	c.record("CreateSection", policy, err)
	return out, err
}

func (c *Client) UpdateSection(policy, id string, in SectionInput) (Item, error) {
	var out Item
	err := c.write(policy, func(s *state) error {
		if err := validateSection(in); err != nil {
			return err
		}
		p := s.writable(policy)
		i := p.sectionIndex(id)
		if i < 0 {
			return fmt.Errorf("%w: section %q", ErrNotFound, id)
		}
		p.Items[i].Description = in.Description
		out = p.Items[i]
		return nil
	})
	c.record("UpdateSection", policy, err)
	return out, err
}

// DeleteSection fails while the section still holds rules, as the real API does.
func (c *Client) DeleteSection(policy, id string) error {
	err := c.write(policy, func(s *state) error {
		p := s.writable(policy)
		si := p.sectionIndex(id)
		if si < 0 {
			return fmt.Errorf("%w: section %q", ErrNotFound, id)
		}
		if n := p.sectionEnd(si) - si - 1; n > 0 {
			return fmt.Errorf("%w: section %q holds %d rule(s); move or delete them first", ErrSectionNotEmpty, id, n)
		}
		p.removeAt(si)
		return nil
	})
	c.record("DeleteSection", policy, err)
	return err
}

// ReorderPolicy sets the order of the whole policy, and which section each rule
// is in, from one list. The list must hold every item of the policy exactly once
// and nothing else, and it must be a valid tree: a section's rules come directly
// after it, each naming it in sectionId. Anything else is rejected and nothing
// changes.
func (c *Client) ReorderPolicy(policy string, entries []PositionEntry) error {
	err := c.write(policy, func(s *state) error {
		p := s.writable(policy)
		items, err := reordered(p, entries)
		if err != nil {
			return err
		}
		p.Items = items
		return nil
	})
	c.record("ReorderPolicy", policy, err)
	return err
}

func reordered(p *Policy, entries []PositionEntry) ([]Item, error) {
	byID := make(map[string]Item, len(p.Items))
	for _, it := range p.Items {
		byID[it.ID] = it
	}

	listed := make(map[string]bool, len(entries))
	var unknown []string
	for _, e := range entries {
		if listed[e.ID] {
			return nil, fmt.Errorf("%w: %q is listed twice", ErrInvalid, e.ID)
		}
		listed[e.ID] = true
		if _, ok := byID[e.ID]; !ok {
			unknown = append(unknown, e.ID)
		}
	}
	var missing []string
	for _, it := range p.Items {
		if !listed[it.ID] {
			missing = append(missing, it.ID)
		}
	}
	if len(unknown) > 0 || len(missing) > 0 {
		return nil, fmt.Errorf("%w: the policy has %d items and the list names %d; not in the policy: [%s]; missing from the list: [%s]",
			ErrOrderMismatch, len(p.Items), len(entries), idList(unknown), idList(missing))
	}

	out := make([]Item, 0, len(entries))
	open := ""
	for i, e := range entries {
		it := byID[e.ID]
		if e.Type != it.Type {
			return nil, fmt.Errorf("%w: entry %d: %q is a %s, not a %s", ErrInvalid, i, e.ID, it.Type, e.Type)
		}
		if it.Type == TypeSection {
			if e.SectionID != "" {
				return nil, fmt.Errorf("%w: entry %d: section %q cannot be in a section", ErrInvalid, i, e.ID)
			}
			open = it.ID
		} else {
			if e.SectionID != "" && e.SectionID != open {
				return nil, fmt.Errorf("%w: entry %d: rule %q is in section %q, which does not directly precede it",
					ErrInvalid, i, e.ID, e.SectionID)
			}
			if e.SectionID == "" {
				open = ""
			}
			it.SectionID = e.SectionID
		}
		out = append(out, it)
	}
	return out, nil
}

// ReorderSection sets the rules of one section and their order. Every rule the
// section holds must be listed. A listed rule that is somewhere else, at the top
// level or in another section, moves into this one. Rules go right after the
// section, in the order given.
func (c *Client) ReorderSection(policy, sectionID string, ruleIDs []string) error {
	err := c.write(policy, func(s *state) error {
		p := s.writable(policy)
		if p.sectionIndex(sectionID) < 0 {
			return fmt.Errorf("%w: section %q", ErrNotFound, sectionID)
		}
		listed := make(map[string]bool, len(ruleIDs))
		for _, id := range ruleIDs {
			i := p.indexOf(id)
			switch {
			case i < 0:
				return fmt.Errorf("%w: rule %q", ErrNotFound, id)
			case !p.Items[i].IsRule():
				return fmt.Errorf("%w: %q is a section; only rules go in a section", ErrInvalid, id)
			case listed[id]:
				return fmt.Errorf("%w: %q is listed twice", ErrInvalid, id)
			}
			listed[id] = true
		}
		var missing []string
		for _, it := range p.Items {
			if it.SectionID == sectionID && !listed[it.ID] {
				missing = append(missing, it.ID)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("%w: section %q holds rules the list leaves out: [%s]", ErrOrderMismatch, sectionID, idList(missing))
		}

		moving := make(map[string]Item, len(ruleIDs))
		var rest []Item
		for _, it := range p.Items {
			if listed[it.ID] {
				moving[it.ID] = it
				continue
			}
			rest = append(rest, it)
		}
		items := make([]Item, 0, len(p.Items))
		for _, it := range rest {
			items = append(items, it)
			if it.ID != sectionID {
				continue
			}
			for _, id := range ruleIDs {
				r := moving[id]
				r.SectionID = sectionID
				items = append(items, r)
			}
		}
		p.Items = items
		return nil
	})
	c.record("ReorderSection", policy, err)
	return err
}
