// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import (
	"fmt"
	"strings"
)

// Surgery on a policy's flat item list. The two things that must hold after
// every write are checked by checkInvariants: positions are the indexes, and a
// section's rules follow it directly.

func (p *Policy) indexOf(id string) int {
	for i, it := range p.Items {
		if it.ID == id {
			return i
		}
	}
	return -1
}

// sectionIndex is the index of the section with this id, or -1 if there is no
// such section (a rule with this id is not one).
func (p *Policy) sectionIndex(id string) int {
	if i := p.indexOf(id); i >= 0 && p.Items[i].Type == TypeSection {
		return i
	}
	return -1
}

// ruleIndex is the index of the rule with this id, or -1.
func (p *Policy) ruleIndex(id string) int {
	if i := p.indexOf(id); i >= 0 && p.Items[i].IsRule() {
		return i
	}
	return -1
}

// sectionEnd is the index just after the last rule of the section at index si:
// where one more rule of the section goes.
func (p *Policy) sectionEnd(si int) int {
	i := si + 1
	for i < len(p.Items) && p.Items[i].SectionID == p.Items[si].ID {
		i++
	}
	return i
}

func (p *Policy) insertAt(i int, it Item) {
	p.Items = append(p.Items, Item{})
	copy(p.Items[i+1:], p.Items[i:])
	p.Items[i] = it
}

func (p *Policy) removeAt(i int) Item {
	it := p.Items[i]
	p.Items = append(p.Items[:i], p.Items[i+1:]...)
	return it
}

// renumber makes every position its item's index.
func (p *Policy) renumber() {
	for i := range p.Items {
		p.Items[i].Position = i
	}
}

// checkInvariants fails if the stored list breaks what the API promises: a
// position that is not the index, an id used twice, or a rule whose sectionId
// is not the section directly above its run of rules. It runs before every save,
// so a bug in the mock can never persist a file the real API could not hold.
func (p *Policy) checkInvariants() error {
	seen := map[string]bool{}
	open := ""
	for i, it := range p.Items {
		if seen[it.ID] {
			return fmt.Errorf("item %q is in the policy twice", it.ID)
		}
		seen[it.ID] = true
		if it.Position != i {
			return fmt.Errorf("item %q is at index %d but has position %d", it.ID, i, it.Position)
		}
		switch it.Type {
		case TypeSection:
			if it.SectionID != "" {
				return fmt.Errorf("section %q has a sectionId: sections cannot nest", it.ID)
			}
			open = it.ID
		case TypeRule:
			if it.SectionID == "" {
				open = ""
				continue
			}
			if it.SectionID != open {
				return fmt.Errorf("rule %q says it is in section %q, which is not directly above it", it.ID, it.SectionID)
			}
		default:
			return fmt.Errorf("item %q has unknown type %q", it.ID, it.Type)
		}
	}
	return nil
}

// idList names at most a few ids, for an error message.
func idList(ids []string) string {
	const most = 5
	if len(ids) > most {
		return strings.Join(ids[:most], ", ") + fmt.Sprintf(" and %d more", len(ids)-most)
	}
	return strings.Join(ids, ", ")
}

func validateRule(in RuleInput) error {
	if in.Description == "" {
		return fmt.Errorf("%w: rule description is required", ErrInvalid)
	}
	if in.Action != "allow" && in.Action != "block" {
		return fmt.Errorf("%w: rule action must be \"allow\" or \"block\", got %q", ErrInvalid, in.Action)
	}
	return nil
}

func validateSection(in SectionInput) error {
	if in.Description == "" {
		return fmt.Errorf("%w: section description is required", ErrInvalid)
	}
	return nil
}
