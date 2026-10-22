// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import "fmt"

// Tree surgery shared by the core and extension operations. A container is the
// top level (section == -1) or one section, addressed by its top-level index.

type loc struct {
	section int
	idx     int
}

const topLevel = -1

func (p *Policy) locate(id string) (loc, bool) {
	for i, it := range p.Items {
		if it.ID() == id {
			return loc{section: topLevel, idx: i}, true
		}
		if it.Section != nil {
			for j, r := range it.Section.Rules {
				if r.ID == id {
					return loc{section: i, idx: j}, true
				}
			}
		}
	}
	return loc{}, false
}

func (p *Policy) sectionIndex(id string) int {
	for i, it := range p.Items {
		if it.Section != nil && it.Section.ID == id {
			return i
		}
	}
	return -1
}

func (p *Policy) at(l loc) Item {
	if l.section == topLevel {
		return p.Items[l.idx]
	}
	r := p.Items[l.section].Section.Rules[l.idx]
	return Item{Type: TypeRule, Rule: &r}
}

// take removes the item and returns it. Indexes after it shift down.
func (p *Policy) take(l loc) Item {
	if l.section == topLevel {
		it := p.Items[l.idx]
		p.Items = append(p.Items[:l.idx:l.idx], p.Items[l.idx+1:]...)
		return it
	}
	s := p.Items[l.section].Section
	r := s.Rules[l.idx]
	s.Rules = append(s.Rules[:l.idx:l.idx], s.Rules[l.idx+1:]...)
	return Item{Type: TypeRule, Rule: &r}
}

func (p *Policy) put(section, idx int, it Item) {
	if section == topLevel {
		p.Items = append(p.Items[:idx:idx], append([]Item{it}, p.Items[idx:]...)...)
		return
	}
	s := p.Items[section].Section
	s.Rules = append(s.Rules[:idx:idx], append([]Rule{*it.Rule}, s.Rules[idx:]...)...)
}

func (p *Policy) containerLen(section int) int {
	if section == topLevel {
		return len(p.Items)
	}
	return len(p.Items[section].Section.Rules)
}

func (p *Policy) indexIn(section int, id string) int {
	for i := 0; i < p.containerLen(section); i++ {
		if p.at(loc{section: section, idx: i}).ID() == id {
			return i
		}
	}
	return -1
}

// containerOf resolves a section id ("" for the top level) to a container.
func (p *Policy) containerOf(sectionID string) (int, error) {
	if sectionID == "" {
		return topLevel, nil
	}
	si := p.sectionIndex(sectionID)
	if si < 0 {
		return 0, fmt.Errorf("%w: section %q", ErrNotFound, sectionID)
	}
	return si, nil
}

func describeContainer(p *Policy, section int) string {
	if section == topLevel {
		return "the top level"
	}
	return fmt.Sprintf("section %q", p.Items[section].Section.Name)
}

// place inserts it according to a manual placement directive.
func (p *Policy) place(it Item, target Placement) error {
	section, err := p.containerOf(target.SectionID)
	if err != nil {
		return err
	}
	if section != topLevel && it.Section != nil {
		return fmt.Errorf("%w: sections cannot be nested, so section %q cannot go into a section", ErrInvalid, it.Section.Name)
	}

	var idx int
	switch target.Where {
	case Top, "":
		idx = 0
	case Bottom:
		idx = p.containerLen(section)
	case Before, After:
		if target.Anchor == "" {
			return fmt.Errorf("%w: %q needs an anchor", ErrInvalid, target.Where)
		}
		if target.Anchor == it.ID() {
			return fmt.Errorf("%w: %q cannot be anchored on itself", ErrInvalid, it.ID())
		}
		a := p.indexIn(section, target.Anchor)
		if a < 0 {
			return fmt.Errorf("%w: anchor %q is not in %s", ErrInvalid, target.Anchor, describeContainer(p, section))
		}
		idx = a
		if target.Where == After {
			idx = a + 1
		}
	default:
		return fmt.Errorf("%w: unknown placement %q", ErrInvalid, target.Where)
	}
	p.put(section, idx, it)
	return nil
}

func indexOf(p *Policy, id string) int {
	for _, e := range flatten(p) {
		if e.ID == id {
			return e.Index
		}
	}
	return 0
}

func validateRule(in RuleInput) error {
	if in.Name == "" {
		return fmt.Errorf("%w: rule name is required", ErrInvalid)
	}
	if in.Action != "allow" && in.Action != "block" {
		return fmt.Errorf("%w: rule action must be \"allow\" or \"block\", got %q", ErrInvalid, in.Action)
	}
	return nil
}

func validateSection(in SectionInput) error {
	if in.Name == "" {
		return fmt.Errorf("%w: section name is required", ErrInvalid)
	}
	return nil
}
