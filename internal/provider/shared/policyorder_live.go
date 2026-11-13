// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"
	"errors"
	"fmt"
)

// The type names the API uses for the two kinds of row.
const (
	OrderEntryRule    = "Rule"
	OrderEntrySection = "Section"
)

// OrderEntry is one item of a policy order, as the policy positions endpoint takes it.
type OrderEntry struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	SectionID string `json:"sectionId,omitempty"`
}

// LiveRule is a rule as the listing shows it.
type LiveRule struct {
	ID   string
	Name string
}

// LiveSection is a section with the rules that follow it.
type LiveSection struct {
	ID    string
	Name  string
	Rules []LiveRule
}

// LiveItem is one top-level entry of a policy: exactly one of Rule and Section is set.
type LiveItem struct {
	Rule    *LiveRule
	Section *LiveSection
}

// LiveTree is a policy as the provider sees it: top-level rules and sections in order, each section holding its rules.
type LiveTree struct {
	Items []LiveItem
}

// Section returns the section with the id, or nil.
func (t LiveTree) Section(id string) *LiveSection {
	for _, it := range t.Items {
		if it.Section != nil && it.Section.ID == id {
			return it.Section
		}
	}
	return nil
}

// Entries is the whole live policy as an order list.
func (t LiveTree) Entries() []OrderEntry {
	var out []OrderEntry
	for _, it := range t.Items {
		if it.Section == nil {
			out = append(out, OrderEntry{Type: OrderEntryRule, ID: it.Rule.ID})
			continue
		}
		out = append(out, OrderEntry{Type: OrderEntrySection, ID: it.Section.ID})
		for _, r := range it.Section.Rules {
			out = append(out, OrderEntry{Type: OrderEntryRule, ID: r.ID, SectionID: it.Section.ID})
		}
	}
	return out
}

// TrailingRule is the id of the last top-level rule, which is the baseline (default) rule until the API says which rule is. It is "" when the policy has no top-level rule.
func (t LiveTree) TrailingRule() string {
	for i := len(t.Items) - 1; i >= 0; i-- {
		if t.Items[i].Rule != nil {
			return t.Items[i].Rule.ID
		}
	}
	return ""
}

// ErrChangedWhileReading means every attempt saw the policy change mid-read.
var ErrChangedWhileReading = errors.New("policy kept changing while it was being read")

var errInconsistent = errors.New("inconsistent read")

// liveReadAttempts is how many times a read starts over before giving up.
const liveReadAttempts = 3

func inconsistent(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errInconsistent, fmt.Sprintf(format, args...))
}

// BuildLiveTree rebuilds the tree from the listing rows, and fails when the rows contradict each other, which means a write landed between two pages.
func BuildLiveTree(rows []Item) (LiveTree, error) {
	t := LiveTree{Items: []LiveItem{}}
	seen := map[string]bool{}
	var open *LiveSection
	var first int64
	for i, row := range rows {
		if seen[row.Id] {
			return LiveTree{}, inconsistent("%s %s was listed twice", row.Type, row.Id)
		}
		seen[row.Id] = true
		if row.Position != nil {
			if i == 0 {
				first = *row.Position
			}
			if *row.Position != first+int64(i) {
				return LiveTree{}, inconsistent("%s %s is listed at row %d but has position %d", row.Type, row.Id, i, *row.Position)
			}
		}
		if row.Type == OrderEntrySection {
			open = &LiveSection{ID: row.Id, Name: row.Name, Rules: []LiveRule{}}
			t.Items = append(t.Items, LiveItem{Section: open})
			continue
		}
		r := LiveRule{ID: row.Id, Name: row.Name}
		switch {
		case row.Section == nil:
			open = nil
			t.Items = append(t.Items, LiveItem{Rule: &r})
		case open != nil && open.ID == row.Section.Id:
			open.Rules = append(open.Rules, r)
		default:
			return LiveTree{}, inconsistent("rule %s is listed away from its section", row.Id)
		}
	}
	return t, nil
}

// ReadLiveTree reads the policy and starts over when the pages contradict each other.
func ReadLiveTree(ctx context.Context, api OrderAPI) (LiveTree, error) {
	var last error
	for range liveReadAttempts {
		if err := ctx.Err(); err != nil {
			return LiveTree{}, err
		}
		rows, err := api.ListRows(ctx)
		if err != nil {
			return LiveTree{}, err
		}
		t, err := BuildLiveTree(rows)
		if err == nil {
			return t, nil
		}
		if !errors.Is(err, errInconsistent) {
			return LiveTree{}, err
		}
		last = err
	}
	return LiveTree{}, fmt.Errorf("%w (%d attempts): %w", ErrChangedWhileReading, liveReadAttempts, last)
}
