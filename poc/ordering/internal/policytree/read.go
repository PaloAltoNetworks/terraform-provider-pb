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

// Rule is a rule as read. Action is only set by Read: the listing leaves it
// out, so ReadLayout has none.
type Rule struct {
	ID          string
	Description string
	Position    int
	Enabled     bool
	Action      string
}

// Section is a section with the rules that follow it.
type Section struct {
	ID          string
	Description string
	Position    int
	Rules       []Rule
}

// Item is one top-level entry of a policy: exactly one of Rule and Section is
// set.
type Item struct {
	Rule    *Rule
	Section *Section
}

func (it Item) ID() string {
	if it.Section != nil {
		return it.Section.ID
	}
	return it.Rule.ID
}

// Tree is a policy as the provider sees it: top-level rules and sections in
// order, each section holding its rules.
type Tree struct {
	Items []Item
}

// API is the part of the client Read uses.
type API interface {
	ListPolicy(policy, cursor string, limit int) (mockapi.Page, error)
	GetRule(policy, id string) (mockapi.Item, error)
}

// ErrChangedWhileReading means every attempt saw the policy change mid-read.
var ErrChangedWhileReading = errors.New("policy kept changing while it was being read")

// Attempts is how many times Read starts over before giving up.
const Attempts = 3

// Read returns the live policy as a tree, with every rule's full content.
func Read(c API, policy string) (Tree, error) {
	return read(c, policy, true)
}

// ReadLayout is Read without the GetRule calls: the tree has every id,
// description, position and container, but rules have no action. Enough to
// compute an order or decide what to delete, at the cost of the listing alone.
func ReadLayout(c API, policy string) (Tree, error) {
	return read(c, policy, false)
}

func read(c API, policy string, full bool) (Tree, error) {
	var last error
	for range Attempts {
		t, err := readOnce(c, policy, full)
		if !errors.Is(err, errInconsistent) {
			return t, err
		}
		last = err
	}
	return Tree{}, fmt.Errorf("%w (%d attempts): %w", ErrChangedWhileReading, Attempts, last)
}

var errInconsistent = errors.New("inconsistent read")

func inconsistent(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errInconsistent}, args...)...)
}

func readOnce(c API, policy string, full bool) (Tree, error) {
	rows, err := listAll(c, policy)
	if err != nil {
		return Tree{}, err
	}
	t := Tree{Items: []Item{}}
	var open *Section // the section the last section row started
	for i, row := range rows {
		// Positions are the indexes of the listing. A row that is not where its
		// position says was listed from a different version of the policy.
		if row.Position != i {
			return Tree{}, inconsistent("%s %s is listed at row %d but has position %d", row.Type, row.ID, i, row.Position)
		}
		if row.Type == mockapi.TypeSection {
			open = &Section{ID: row.ID, Description: row.Description, Position: row.Position, Rules: []Rule{}}
			t.Items = append(t.Items, Item{Section: open})
			continue
		}

		r := Rule{ID: row.ID, Description: row.Description, Position: row.Position}
		if row.Enabled != nil {
			r.Enabled = *row.Enabled
		}
		if full {
			v, err := c.GetRule(policy, row.ID)
			if errors.Is(err, mockapi.ErrNotFound) {
				return Tree{}, inconsistent("rule %s was deleted after it was listed", row.ID)
			}
			if err != nil {
				return Tree{}, err
			}
			if v.SectionID != row.SectionID || v.Position != row.Position {
				return Tree{}, inconsistent("rule %s moved after it was listed", row.ID)
			}
			r.Description, r.Enabled, r.Action = v.Description, v.IsEnabled(), v.Action
		}

		switch {
		case row.SectionID == "":
			// A top-level rule closes the section before it.
			open = nil
			t.Items = append(t.Items, Item{Rule: &r})
		case open != nil && open.ID == row.SectionID:
			open.Rules = append(open.Rules, r)
		default:
			// Rows of one section are contiguous and follow its section row.
			return Tree{}, inconsistent("rule %s is listed away from its section", row.ID)
		}
	}
	return t, nil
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
				return nil, inconsistent("%s %s was listed twice", row.Type, row.ID)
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
