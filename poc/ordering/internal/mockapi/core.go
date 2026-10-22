// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import "fmt"

// Core tier: what the real API does today.

func (c *Client) GetRule(policy, id string) (RuleView, error) {
	var out RuleView
	err := c.read(func(s *state) error {
		p := s.policy(policy)
		l, ok := p.locate(id)
		if !ok || p.at(l).Rule == nil {
			return fmt.Errorf("%w: rule %q", ErrNotFound, id)
		}
		out = RuleView{Rule: *p.at(l).Rule, Index: indexOf(p, id)}
		if l.section != topLevel {
			out.SectionID = p.Items[l.section].Section.ID
		}
		return nil
	})
	c.record("GetRule", policy, tierCore, err)
	return out, err
}

func (c *Client) GetSection(policy, id string) (SectionView, error) {
	var out SectionView
	err := c.read(func(s *state) error {
		p := s.policy(policy)
		si := p.sectionIndex(id)
		if si < 0 {
			return fmt.Errorf("%w: section %q", ErrNotFound, id)
		}
		sec := clonePolicy(&Policy{Items: []Item{p.Items[si]}}).Items[0].Section
		out = SectionView{Section: *sec, Index: indexOf(p, id)}
		return nil
	})
	c.record("GetSection", policy, tierCore, err)
	return out, err
}

// CreateRule adds a rule. With no placement it lands at the top of the policy,
// as on the real API; a placement is the real API's create-time directive.
func (c *Client) CreateRule(policy string, in RuleInput, at *Placement) (Rule, error) {
	var out Rule
	err := c.write(policy, func(s *state) error {
		if err := validateRule(in); err != nil {
			return err
		}
		p := s.writable(policy)
		if p.Ordering == OrderingPosition {
			return fmt.Errorf("%w: policy %q orders by position; use CreateRuleAt", ErrWrongOrdering, policy)
		}
		out = Rule{ID: newRuleID(), Name: in.Name, Description: in.Description, Enabled: in.Enabled, Action: in.Action}
		target := Placement{Where: Top}
		if at != nil {
			target = *at
		}
		return p.place(Item{Type: TypeRule, Rule: &out}, target)
	})
	c.record("CreateRule", policy, tierCore, err)
	return out, err
}

func (c *Client) UpdateRule(policy, id string, in RuleInput) (Rule, error) {
	var out Rule
	err := c.write(policy, func(s *state) error {
		if err := validateRule(in); err != nil {
			return err
		}
		p := s.writable(policy)
		l, ok := p.locate(id)
		if !ok || p.at(l).Rule == nil {
			return fmt.Errorf("%w: rule %q", ErrNotFound, id)
		}
		r := ruleRef(p, l)
		r.Name, r.Description, r.Enabled, r.Action = in.Name, in.Description, in.Enabled, in.Action
		out = *r
		return nil
	})
	c.record("UpdateRule", policy, tierCore, err)
	return out, err
}

func (c *Client) DeleteRule(policy, id string) error {
	err := c.write(policy, func(s *state) error {
		p := s.writable(policy)
		l, ok := p.locate(id)
		if !ok || p.at(l).Rule == nil {
			return fmt.Errorf("%w: rule %q", ErrNotFound, id)
		}
		p.take(l)
		return nil
	})
	c.record("DeleteRule", policy, tierCore, err)
	return err
}

// CreateSection adds an empty section, at the top unless placed.
func (c *Client) CreateSection(policy string, in SectionInput, at *Placement) (Section, error) {
	var out Section
	err := c.write(policy, func(s *state) error {
		if err := validateSection(in); err != nil {
			return err
		}
		p := s.writable(policy)
		if p.Ordering == OrderingPosition {
			return fmt.Errorf("%w: policy %q orders by position; use CreateSectionAt", ErrWrongOrdering, policy)
		}
		out = Section{ID: newSectionID(), Name: in.Name, Description: in.Description, Rules: []Rule{}}
		target := Placement{Where: Top}
		if at != nil {
			target = *at
		}
		sec := out
		return p.place(Item{Type: TypeSection, Section: &sec}, target)
	})
	c.record("CreateSection", policy, tierCore, err)
	return out, err
}

func (c *Client) UpdateSection(policy, id string, in SectionInput) (Section, error) {
	var out Section
	err := c.write(policy, func(s *state) error {
		if err := validateSection(in); err != nil {
			return err
		}
		p := s.writable(policy)
		si := p.sectionIndex(id)
		if si < 0 {
			return fmt.Errorf("%w: section %q", ErrNotFound, id)
		}
		sec := p.Items[si].Section
		sec.Name, sec.Description = in.Name, in.Description
		out = *sec
		return nil
	})
	c.record("UpdateSection", policy, tierCore, err)
	return out, err
}

// DeleteSection fails while the section still holds rules, as the real API
// does, unless ExtReleaseSectionRules is enabled: then its rules move to the
// top level first, where the section was.
func (c *Client) DeleteSection(policy, id string) error {
	tier := tierCore
	err := c.write(policy, func(s *state) error {
		p := s.writable(policy)
		si := p.sectionIndex(id)
		if si < 0 {
			return fmt.Errorf("%w: section %q", ErrNotFound, id)
		}
		sec := p.take(loc{section: topLevel, idx: si}).Section
		if len(sec.Rules) == 0 {
			return nil
		}
		if !c.Enabled(ExtReleaseSectionRules) {
			return fmt.Errorf("%w: section %q holds %d rule(s); move or delete them first", ErrSectionNotEmpty, sec.Name, len(sec.Rules))
		}
		tier = tierExtension
		releaseRules(p, si, sec.Rules)
		return nil
	})
	c.record("DeleteSection", policy, tier, err)
	return err
}

func releaseRules(p *Policy, at int, rules []Rule) {
	for i := range rules {
		r := rules[i]
		if p.Ordering == OrderingPosition {
			n := nextPosition(p, topLevel)
			r.Position = &n
			p.put(topLevel, p.containerLen(topLevel), Item{Type: TypeRule, Rule: &r})
			continue
		}
		p.put(topLevel, at+i, Item{Type: TypeRule, Rule: &r})
	}
	if p.Ordering == OrderingPosition {
		sortContainer(p, topLevel)
	}
}

// Move applies the batch in order and atomically: if any move fails, none of
// them is kept. A section moved carries its rules with it.
func (c *Client) Move(policy string, moves []Move) error {
	err := c.write(policy, func(s *state) error {
		if len(moves) > MaxMoves {
			return fmt.Errorf("%w: %d moves, the limit is %d per request", ErrInvalid, len(moves), MaxMoves)
		}
		p := s.writable(policy)
		if p.Ordering == OrderingPosition {
			return fmt.Errorf("%w: policy %q orders by position; set positions instead of moving", ErrWrongOrdering, policy)
		}
		for i, m := range moves {
			l, ok := p.locate(m.Subject)
			if !ok {
				return fmt.Errorf("%w: move %d: item %q", ErrNotFound, i+1, m.Subject)
			}
			if err := p.place(p.take(l), m.Target); err != nil {
				return fmt.Errorf("move %d: %w", i+1, err)
			}
		}
		return nil
	})
	c.record("Move", policy, tierCore, err)
	return err
}

// ruleRef points at the stored rule so it can be edited in place.
func ruleRef(p *Policy, l loc) *Rule {
	if l.section == topLevel {
		return p.Items[l.idx].Rule
	}
	return &p.Items[l.section].Section.Rules[l.idx]
}
