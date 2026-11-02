// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policytree_test

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
)

const pol = "web"

func newClient(t *testing.T, pageCap int) *mockapi.Client {
	t.Helper()
	c, err := mockapi.New(mockapi.Options{DataFile: filepath.Join(t.TempDir(), "data.json"), PageSizeCap: pageCap})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// seed builds a,[S:x,y],b,[T:],c where x is a block rule.
func seed(t *testing.T, c *mockapi.Client) {
	t.Helper()
	rule := func(description, action, section string) {
		if _, err := c.CreateRule(pol, mockapi.RuleInput{Description: description, Action: action, Enabled: true}, section); err != nil {
			t.Fatal(err)
		}
	}
	section := func(description string) string {
		s, err := c.CreateSection(pol, mockapi.SectionInput{Description: description})
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	rule("a", "allow", "")
	s := section("S")
	rule("x", "block", s)
	rule("y", "allow", s)
	rule("b", "allow", "")
	section("T")
	rule("c", "allow", "")
}

// render shows a tree as "a=allow,[S:x=block,y=allow]" with each rule's action,
// so a test compares structure and content at once.
func render(t policytree.Tree) string {
	rule := func(r policytree.Rule) string { return r.Description + "=" + r.Action }
	var parts []string
	for _, it := range t.Items {
		if it.Rule != nil {
			parts = append(parts, rule(*it.Rule))
			continue
		}
		var rs []string
		for _, r := range it.Section.Rules {
			rs = append(rs, rule(r))
		}
		parts = append(parts, "["+it.Section.Description+":"+strings.Join(rs, ",")+"]")
	}
	return strings.Join(parts, ",")
}

// Every page size, from one row per page up, rebuilds the same tree as the
// mock stores, ids, positions and content included.
func TestReadRebuildsTheStoredTree(t *testing.T) {
	for _, pageCap := range []int{1, 2, 3, 0} {
		c := newClient(t, pageCap)
		seed(t, c)
		stored, _ := c.Snapshot(pol)
		got, err := policytree.Read(c, pol)
		if err != nil {
			t.Fatalf("cap %d: %v", pageCap, err)
		}
		if render(got) != "a=allow,[S:x=block,y=allow],b=allow,[T:],c=allow" {
			t.Errorf("cap %d: got %s", pageCap, render(got))
		}
		// The stored list is a,S,x,y,b,T,c.
		s := got.Items[1].Section
		if s.ID != stored.Items[1].ID || s.Rules[0].ID != stored.Items[2].ID || s.Rules[1].ID != stored.Items[3].ID {
			t.Errorf("cap %d: ids differ", pageCap)
		}
		if s.Position != 1 || s.Rules[0].Position != 2 || s.Rules[1].Position != 3 || got.Items[2].Rule.Position != 4 || got.Items[4].Rule.Position != 6 {
			t.Errorf("cap %d: positions are not the stored ones: %+v", pageCap, got)
		}
		if !s.Rules[0].Enabled || s.Description != "S" {
			t.Errorf("cap %d: content lost: %+v", pageCap, s)
		}
	}
}

func TestReadEmptyPolicy(t *testing.T) {
	got, err := policytree.Read(newClient(t, 0), pol)
	if err != nil || len(got.Items) != 0 || got.Items == nil {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestReadLayoutSkipsGetRule(t *testing.T) {
	c := newClient(t, 0)
	seed(t, c)
	spy := &spyAPI{API: c}
	got, err := policytree.ReadLayout(spy, pol)
	if err != nil {
		t.Fatal(err)
	}
	if spy.getRules != 0 || render(got) != "a=,[S:x=,y=],b=,[T:],c=" {
		t.Errorf("got %s after %d GetRule calls", render(got), spy.getRules)
	}
	if _, err := policytree.Read(spy, pol); err != nil || spy.getRules != 5 {
		t.Errorf("full read: %d GetRule calls, %v", spy.getRules, err)
	}
}

// spyAPI counts calls and runs a hook before chosen ones, to make a write land
// in the middle of a read.
type spyAPI struct {
	policytree.API
	getRules, lists int
	beforeList      func(cursor string)
	beforeGetRule   func(n int)
}

func (s *spyAPI) ListPolicy(policy, cursor string, limit int) (mockapi.Page, error) {
	s.lists++
	if s.beforeList != nil {
		s.beforeList(cursor)
	}
	return s.API.ListPolicy(policy, cursor, limit)
}

func (s *spyAPI) GetRule(policy, id string) (mockapi.Item, error) {
	s.getRules++
	if s.beforeGetRule != nil {
		s.beforeGetRule(s.getRules)
	}
	return s.API.GetRule(policy, id)
}

func idOf(t *testing.T, c *mockapi.Client, description string) string {
	t.Helper()
	p, _ := c.Snapshot(pol)
	for _, it := range p.Items {
		if it.Description == description {
			return it.ID
		}
	}
	t.Fatalf("%s not found", description)
	return ""
}

// reorder rewrites the whole order of the live policy: edit gets the current
// entries, and returns the ones to apply.
func reorder(t *testing.T, c *mockapi.Client, edit func([]mockapi.PositionEntry) []mockapi.PositionEntry) {
	t.Helper()
	p, _ := c.Snapshot(pol)
	var entries []mockapi.PositionEntry
	for _, it := range p.Items {
		entries = append(entries, mockapi.PositionEntry{Type: it.Type, ID: it.ID, SectionID: it.SectionID})
	}
	if err := c.ReorderPolicy(pol, edit(entries)); err != nil {
		t.Fatal(err)
	}
}

// swap exchanges two entries; the ids say which.
func swap(entries []mockapi.PositionEntry, a, b string) []mockapi.PositionEntry {
	ia, ib := -1, -1
	for i, e := range entries {
		switch e.ID {
		case a:
			ia = i
		case b:
			ib = i
		}
	}
	entries[ia], entries[ib] = entries[ib], entries[ia]
	return entries
}

// Each case makes one write land mid-read, once. The read must notice, start
// over, and return the policy as it is after the write.
func TestReadRetriesWhenThePolicyChangesMidRead(t *testing.T) {
	cases := map[string]struct {
		pageCap int
		// Runs once, before the second page or the first GetRule.
		onList, onGetRule func(t *testing.T, c *mockapi.Client)
		want              string
	}{
		"rule inserted between pages repeats a row": {
			pageCap: 2,
			onList: func(t *testing.T, c *mockapi.Client) {
				created, err := c.CreateRule(pol, mockapi.RuleInput{Description: "new", Action: "allow"}, "")
				if err != nil {
					t.Fatal(err)
				}
				// Created at the end; the move to the top is what shifts the rows.
				reorder(t, c, func(es []mockapi.PositionEntry) []mockapi.PositionEntry {
					return append([]mockapi.PositionEntry{{Type: mockapi.TypeRule, ID: created.ID}}, es[:len(es)-1]...)
				})
			},
			want: "new=allow,a=allow,[S:x=block,y=allow],b=allow,[T:],c=allow",
		},
		"rule deleted between pages skips a row": {
			pageCap: 2,
			onList: func(t *testing.T, c *mockapi.Client) {
				if err := c.DeleteRule(pol, idOf(t, c, "a")); err != nil {
					t.Fatal(err)
				}
			},
			want: "[S:x=block,y=allow],b=allow,[T:],c=allow",
		},
		"rule deleted after it was listed": {
			onGetRule: func(t *testing.T, c *mockapi.Client) {
				if err := c.DeleteRule(pol, idOf(t, c, "c")); err != nil {
					t.Fatal(err)
				}
			},
			want: "a=allow,[S:x=block,y=allow],b=allow,[T:]",
		},
		"rule moved into a section after it was listed": {
			onGetRule: func(t *testing.T, c *mockapi.Client) {
				b, tID := idOf(t, c, "b"), idOf(t, c, "T")
				reorder(t, c, func(es []mockapi.PositionEntry) []mockapi.PositionEntry {
					// a,S,x,y,b,T,c becomes a,S,x,y,T,b,c with b in T.
					return swapInto(swap(es, b, tID), b, tID)
				})
			},
			want: "a=allow,[S:x=block,y=allow],[T:b=allow],c=allow",
		},
		"rules swapped inside their section after they were listed": {
			onGetRule: func(t *testing.T, c *mockapi.Client) {
				x, y := idOf(t, c, "x"), idOf(t, c, "y")
				reorder(t, c, func(es []mockapi.PositionEntry) []mockapi.PositionEntry { return swap(es, x, y) })
			},
			want: "a=allow,[S:y=allow,x=block],b=allow,[T:],c=allow",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newClient(t, tc.pageCap)
			seed(t, c)
			spy := &spyAPI{API: c}
			if tc.onList != nil {
				fired := false
				spy.beforeList = func(cursor string) {
					if cursor != "" && !fired {
						fired = true
						tc.onList(t, c)
					}
				}
			}
			if tc.onGetRule != nil {
				spy.beforeGetRule = func(n int) {
					if n == 1 {
						tc.onGetRule(t, c)
					}
				}
			}
			got, err := policytree.Read(spy, pol)
			if err != nil {
				t.Fatal(err)
			}
			if render(got) != tc.want {
				t.Errorf("got %s, want %s", render(got), tc.want)
			}
		})
	}
}

// swapInto marks rule as being in section.
func swapInto(entries []mockapi.PositionEntry, rule, section string) []mockapi.PositionEntry {
	for i := range entries {
		if entries[i].ID == rule {
			entries[i].SectionID = section
		}
	}
	return entries
}

func TestReadGivesUpWhenThePolicyNeverSettles(t *testing.T) {
	c := newClient(t, 2)
	seed(t, c)
	spy := &spyAPI{API: c}
	n := 0
	spy.beforeList = func(cursor string) {
		// A write between two pages of every attempt.
		if cursor != "" {
			n++
			if _, err := c.CreateRule(pol, mockapi.RuleInput{Description: fmt.Sprintf("r%d", n), Action: "allow"}, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, err := policytree.Read(spy, pol)
	if !errors.Is(err, policytree.ErrChangedWhileReading) {
		t.Errorf("got %v", err)
	}
}

// fakeList answers ListPolicy with fixed rows, to show the read refusing a
// listing the real mock would never produce.
type fakeList struct{ rows []mockapi.OrderEntry }

func (f fakeList) ListPolicy(string, string, int) (mockapi.Page, error) {
	total := len(f.rows)
	return mockapi.Page{Items: f.rows, TotalCount: &total}, nil
}

func (f fakeList) GetRule(string, string) (mockapi.Item, error) {
	return mockapi.Item{}, mockapi.ErrNotFound
}

func TestReadRejectsRowsWhosePositionIsNotTheirIndex(t *testing.T) {
	rule := func(id string, position int) mockapi.OrderEntry {
		on := true
		return mockapi.OrderEntry{Type: mockapi.TypeRule, ID: id, Description: id, Position: position, Enabled: &on}
	}
	for name, rows := range map[string][]mockapi.OrderEntry{
		"a gap":       {rule("a", 0), rule("b", 2)},
		"a repeat":    {rule("a", 0), rule("b", 0)},
		"one based":   {rule("a", 1), rule("b", 2)},
		"out of line": {rule("a", 1), rule("b", 0)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := policytree.ReadLayout(fakeList{rows}, pol)
			if !errors.Is(err, policytree.ErrChangedWhileReading) || !strings.Contains(err.Error(), "position") {
				t.Errorf("got %v", err)
			}
		})
	}
	if got, err := policytree.ReadLayout(fakeList{[]mockapi.OrderEntry{rule("a", 0), rule("b", 1)}}, pol); err != nil || len(got.Items) != 2 {
		t.Errorf("consecutive positions read fine: got %+v, %v", got, err)
	}
}
