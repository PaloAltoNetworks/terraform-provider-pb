// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package policytree reads a whole policy the way a provider has to on the
// real API, which has no single call returning the tree:
//
//  1. page through ListPolicy (the real GetSecurityPolicy), which returns flat
//     rows in evaluation order, each rule pointing at its section;
//  2. GetRule every rule, for the content the listing leaves out (on the real
//     API, the rule's controls; in the mock, its action);
//  3. rebuild the tree from the rows.
//
// The reads are separate calls, so a write landing between them can make the
// rows contradict each other. Read checks for that and starts over.
package policytree

import (
	"errors"
	"fmt"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// API is the part of the client Read uses.
type API interface {
	ListPolicy(policy, cursor string, limit int) (mockapi.Page, error)
	GetRule(policy, id string) (mockapi.RuleView, error)
}

// ErrChangedWhileReading means every attempt saw the policy change mid-read.
var ErrChangedWhileReading = errors.New("policy kept changing while it was being read")

// Attempts is how many times Read starts over before giving up.
const Attempts = 3

// Read returns the live policy as a tree, with every rule's full content.
func Read(c API, policy string) (mockapi.Policy, error) {
	return read(c, policy, true)
}

// ReadLayout is Read without the GetRule calls: the tree has every id, name
// and container, but rules have no action. Enough to compute moves or decide
// what to delete, at the cost of the listing alone.
func ReadLayout(c API, policy string) (mockapi.Policy, error) {
	return read(c, policy, false)
}

func read(c API, policy string, full bool) (mockapi.Policy, error) {
	var last error
	for range Attempts {
		p, err := readOnce(c, policy, full)
		if !errors.Is(err, errInconsistent) {
			return p, err
		}
		last = err
	}
	return mockapi.Policy{}, fmt.Errorf("%w (%d attempts): %w", ErrChangedWhileReading, Attempts, last)
}

var errInconsistent = errors.New("inconsistent read")

func inconsistent(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errInconsistent}, args...)...)
}

func readOnce(c API, policy string, full bool) (mockapi.Policy, error) {
	rows, err := listAll(c, policy)
	if err != nil {
		return mockapi.Policy{}, err
	}
	p := mockapi.Policy{Name: policy, Ordering: mockapi.OrderingManual, Items: []mockapi.Item{}}
	var open *mockapi.Section // the section the last section row started
	for _, row := range rows {
		if row.Position != nil {
			p.Ordering = mockapi.OrderingPosition
		}
		if row.Type == mockapi.TypeSection {
			p.Items = append(p.Items, mockapi.Item{Type: mockapi.TypeSection, Section: &mockapi.Section{
				ID: row.ID, Name: row.Name, Description: row.Description, Position: row.Position, Rules: []mockapi.Rule{},
			}})
			open = p.Items[len(p.Items)-1].Section
			continue
		}

		r := mockapi.Rule{ID: row.ID, Name: row.Name, Description: row.Description, Position: row.Position}
		if row.Enabled != nil {
			r.Enabled = *row.Enabled
		}
		if full {
			v, err := c.GetRule(policy, row.ID)
			if errors.Is(err, mockapi.ErrNotFound) {
				return mockapi.Policy{}, inconsistent("rule %q was deleted after it was listed", row.Name)
			}
			if err != nil {
				return mockapi.Policy{}, err
			}
			if v.SectionID != row.SectionID {
				return mockapi.Policy{}, inconsistent("rule %q moved after it was listed", row.Name)
			}
			r = v.Rule
		}

		switch {
		case row.SectionID == "":
			// A top-level rule closes the section before it.
			open = nil
			p.Items = append(p.Items, mockapi.Item{Type: mockapi.TypeRule, Rule: &r})
		case open != nil && open.ID == row.SectionID:
			open.Rules = append(open.Rules, r)
		default:
			// Rows of one section are contiguous and follow its section row.
			return mockapi.Policy{}, inconsistent("rule %q is listed away from its section", row.Name)
		}
	}
	return p, nil
}

// listAll pages through the listing. Pages are separate reads, so a write in
// between can repeat a row or skip one. A repeat shows as a duplicate id; a
// skip shows as fewer rows than the first page's total.
func listAll(c API, policy string) ([]mockapi.OrderEntry, error) {
	var rows []mockapi.OrderEntry
	seen := map[string]bool{}
	total := -1
	cursor := ""
	for {
		page, err := c.ListPolicy(policy, cursor, mockapi.MaxPageSize)
		if err != nil {
			return nil, err
		}
		if page.TotalCount != nil {
			total = *page.TotalCount
		}
		for _, row := range page.Items {
			if seen[row.ID] {
				return nil, inconsistent("%s %q was listed twice", row.Type, row.Name)
			}
			seen[row.ID] = true
			rows = append(rows, row)
		}
		if !page.HasNextPage {
			break
		}
		cursor = page.Cursor
	}
	if total >= 0 && len(rows) != total {
		return nil, inconsistent("listed %d rows, the first page reported %d", len(rows), total)
	}
	return rows, nil
}
