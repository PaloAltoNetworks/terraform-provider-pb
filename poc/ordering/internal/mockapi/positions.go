// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import (
	"fmt"
	"sort"
)

// Extension tier, ExtPositions: every item stores a sparse position and each
// container (the top level, or one section) is kept sorted by it. Positions
// are scoped to their container, so a section's rules never collide with
// anything outside it. Two items in one container cannot share a position.
//
// A policy switches to OrderingPosition on its first positioned write if it is
// still empty; a manually ordered policy with items must be converted
// explicitly, so nothing changes mode by accident.

// Step used when the server picks a position: after the last item, or on
// conversion. Matches the "10, 20, 30" convention users are expected to follow.
const positionStep = 10

func (c *Client) positioned(p *Policy) error {
	if err := c.requireExt(ExtPositions); err != nil {
		return err
	}
	switch {
	case p.Ordering == OrderingPosition:
		return nil
	case len(p.Items) == 0:
		p.Ordering = OrderingPosition
		return nil
	default:
		return fmt.Errorf("%w: policy %q is ordered manually and has items; convert it first", ErrWrongOrdering, p.Name)
	}
}

// ConvertToPositionOrdering numbers every container 10, 20, 30... in its
// current order and switches the policy to position ordering.
func (c *Client) ConvertToPositionOrdering(policy string) error {
	err := c.write(policy, func(s *state) error {
		if err := c.requireExt(ExtPositions); err != nil {
			return err
		}
		p := s.writable(policy)
		if p.Ordering == OrderingPosition {
			return nil
		}
		for i := range p.Items {
			n := int64((i + 1) * positionStep)
			if p.Items[i].Section != nil {
				p.Items[i].Section.Position = &n
				for j := range p.Items[i].Section.Rules {
					m := int64((j + 1) * positionStep)
					p.Items[i].Section.Rules[j].Position = &m
				}
				continue
			}
			p.Items[i].Rule.Position = &n
		}
		p.Ordering = OrderingPosition
		return nil
	})
	c.record("ConvertToPositionOrdering", policy, tierExtension, err)
	return err
}

// CreateRuleAt adds a rule to a container ("" for the top level) at a
// position. A nil position means after the last item.
func (c *Client) CreateRuleAt(policy string, in RuleInput, sectionID string, position *int64) (Rule, error) {
	var out Rule
	err := c.write(policy, func(s *state) error {
		if err := validateRule(in); err != nil {
			return err
		}
		p := s.writable(policy)
		if err := c.positioned(p); err != nil {
			return err
		}
		section, err := p.containerOf(sectionID)
		if err != nil {
			return err
		}
		out = Rule{ID: newRuleID(), Name: in.Name, Description: in.Description, Enabled: in.Enabled, Action: in.Action}
		pos, err := choosePosition(p, section, position, out.ID)
		if err != nil {
			return err
		}
		out.Position = &pos
		r := out
		p.put(section, p.containerLen(section), Item{Type: TypeRule, Rule: &r})
		sortContainer(p, section)
		return nil
	})
	c.record("CreateRuleAt", policy, tierExtension, err)
	return out, err
}

// PlaceRule sets a rule's container and position in one write.
func (c *Client) PlaceRule(policy, id, sectionID string, position int64) (Rule, error) {
	var out Rule
	err := c.write(policy, func(s *state) error {
		p := s.writable(policy)
		if err := c.positioned(p); err != nil {
			return err
		}
		l, ok := p.locate(id)
		if !ok || p.at(l).Rule == nil {
			return fmt.Errorf("%w: rule %q", ErrNotFound, id)
		}
		if _, err := p.containerOf(sectionID); err != nil {
			return err
		}
		it := p.take(l)
		// Resolved after take: removing a top-level rule can shift the section.
		section, _ := p.containerOf(sectionID)
		pos, err := choosePosition(p, section, &position, id)
		if err != nil {
			return err
		}
		it.Rule.Position = &pos
		p.put(section, p.containerLen(section), it)
		sortContainer(p, section)
		out = *it.Rule
		return nil
	})
	c.record("PlaceRule", policy, tierExtension, err)
	return out, err
}

func (c *Client) CreateSectionAt(policy string, in SectionInput, position *int64) (Section, error) {
	var out Section
	err := c.write(policy, func(s *state) error {
		if err := validateSection(in); err != nil {
			return err
		}
		p := s.writable(policy)
		if err := c.positioned(p); err != nil {
			return err
		}
		out = Section{ID: newSectionID(), Name: in.Name, Description: in.Description, Rules: []Rule{}}
		pos, err := choosePosition(p, topLevel, position, out.ID)
		if err != nil {
			return err
		}
		out.Position = &pos
		sec := out
		p.put(topLevel, p.containerLen(topLevel), Item{Type: TypeSection, Section: &sec})
		sortContainer(p, topLevel)
		return nil
	})
	c.record("CreateSectionAt", policy, tierExtension, err)
	return out, err
}

// PlaceSection changes a section's position; its rules move with it.
func (c *Client) PlaceSection(policy, id string, position int64) (Section, error) {
	var out Section
	err := c.write(policy, func(s *state) error {
		p := s.writable(policy)
		if err := c.positioned(p); err != nil {
			return err
		}
		si := p.sectionIndex(id)
		if si < 0 {
			return fmt.Errorf("%w: section %q", ErrNotFound, id)
		}
		pos, err := choosePosition(p, topLevel, &position, id)
		if err != nil {
			return err
		}
		p.Items[si].Section.Position = &pos
		out = *p.Items[si].Section
		sortContainer(p, topLevel)
		return nil
	})
	c.record("PlaceSection", policy, tierExtension, err)
	return out, err
}

// PositionTakenBy reports which item, other than excludeID, holds position in
// the container ("" for the top level). An empty ID means it is free. Read
// only: it lets a plan fail on a tie with an item already in the policy.
func (c *Client) PositionTakenBy(policy, sectionID string, position int64, excludeID string) (OrderEntry, error) {
	var out OrderEntry
	err := c.read(func(s *state) error {
		if err := c.requireExt(ExtPositions); err != nil {
			return err
		}
		p := s.policy(policy)
		section, err := p.containerOf(sectionID)
		if err != nil {
			return err
		}
		if other := holder(p, section, position, excludeID); other != nil {
			out = OrderEntry{Type: other.Type, ID: other.ID(), Name: other.Name(), Index: indexOf(p, other.ID()), Position: other.position()}
			if section != topLevel {
				out.SectionID = sectionID
			}
		}
		return nil
	})
	c.record("PositionTakenBy", policy, tierExtension, err)
	return out, err
}

func holder(p *Policy, section int, position int64, excludeID string) *Item {
	for i := 0; i < p.containerLen(section); i++ {
		it := p.at(loc{section: section, idx: i})
		if it.ID() == excludeID {
			continue
		}
		if pos := it.position(); pos != nil && *pos == position {
			return &it
		}
	}
	return nil
}

func choosePosition(p *Policy, section int, requested *int64, selfID string) (int64, error) {
	if requested == nil {
		return nextPosition(p, section), nil
	}
	if *requested < 1 {
		return 0, fmt.Errorf("%w: position must be 1 or more, got %d", ErrInvalid, *requested)
	}
	if other := holder(p, section, *requested, selfID); other != nil {
		return 0, fmt.Errorf("%w: position %d in %s is held by %s %q (%s)",
			ErrPositionTaken, *requested, describeContainer(p, section), other.Type, other.Name(), other.ID())
	}
	return *requested, nil
}

func nextPosition(p *Policy, section int) int64 {
	var highest int64
	for i := 0; i < p.containerLen(section); i++ {
		if pos := p.at(loc{section: section, idx: i}).position(); pos != nil && *pos > highest {
			highest = *pos
		}
	}
	return highest + positionStep
}

// Stable, so items without a position (none, in a converted policy) keep
// their relative order at the end.
func sortContainer(p *Policy, section int) {
	key := func(it Item) int64 {
		if pos := it.position(); pos != nil {
			return *pos
		}
		return 1<<62 - 1
	}
	if section == topLevel {
		sort.SliceStable(p.Items, func(i, j int) bool { return key(p.Items[i]) < key(p.Items[j]) })
		return
	}
	rules := p.Items[section].Section.Rules
	sort.SliceStable(rules, func(i, j int) bool {
		return key(Item{Rule: &rules[i]}) < key(Item{Rule: &rules[j]})
	})
}
