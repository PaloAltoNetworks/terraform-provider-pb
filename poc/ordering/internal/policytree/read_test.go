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

func bottom(section string) *mockapi.Placement {
	return &mockapi.Placement{Where: mockapi.Bottom, SectionID: section}
}

// seed builds a,[S:x,y],b,[T:],c where x is a block rule.
func seed(t *testing.T, c *mockapi.Client) {
	t.Helper()
	rule := func(name, action, section string) {
		if _, err := c.CreateRule(pol, mockapi.RuleInput{Name: name, Action: action, Enabled: true}, bottom(section)); err != nil {
			t.Fatal(err)
		}
	}
	section := func(name string) string {
		s, err := c.CreateSection(pol, mockapi.SectionInput{Name: name, Description: name + " desc"}, bottom(""))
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

// render shows a tree as "a,[S:x,y],b" with each rule's action, so a test
// compares structure and content at once.
func render(p mockapi.Policy) string {
	rule := func(r mockapi.Rule) string { return r.Name + "=" + r.Action }
	var parts []string
	for _, it := range p.Items {
		if it.Rule != nil {
			parts = append(parts, rule(*it.Rule))
			continue
		}
		var rs []string
		for _, r := range it.Section.Rules {
			rs = append(rs, rule(r))
		}
		parts = append(parts, "["+it.Section.Name+":"+strings.Join(rs, ",")+"]")
	}
	return strings.Join(parts, ",")
}

// Every page size, from one row per page up, rebuilds the same tree as the
// mock stores, ids and content included.
func TestReadRebuildsTheStoredTree(t *testing.T) {
	for _, pageCap := range []int{1, 2, 3, 0} {
		c := newClient(t, pageCap)
		seed(t, c)
		want, _ := c.Snapshot(pol)
		got, err := policytree.Read(c, pol)
		if err != nil {
			t.Fatalf("cap %d: %v", pageCap, err)
		}
		if render(got) != render(want) || render(got) != "a=allow,[S:x=block,y=allow],b=allow,[T:],c=allow" {
			t.Errorf("cap %d: got %s, want %s", pageCap, render(got), render(want))
		}
		if got.Items[1].Section.ID != want.Items[1].Section.ID || got.Items[1].Section.Rules[0].ID != want.Items[1].Section.Rules[0].ID {
			t.Errorf("cap %d: ids differ", pageCap)
		}
		if got.Items[1].Section.Description != "S desc" {
			t.Errorf("cap %d: section description lost", pageCap)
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

func (s *spyAPI) GetRule(policy, id string) (mockapi.RuleView, error) {
	s.getRules++
	if s.beforeGetRule != nil {
		s.beforeGetRule(s.getRules)
	}
	return s.API.GetRule(policy, id)
}

func idOf(t *testing.T, c *mockapi.Client, name string) string {
	t.Helper()
	p, _ := c.Snapshot(pol)
	for _, it := range p.Items {
		if it.Name() == name {
			return it.ID()
		}
		if it.Section != nil {
			for _, r := range it.Section.Rules {
				if r.Name == name {
					return r.ID
				}
			}
		}
	}
	t.Fatalf("%s not found", name)
	return ""
}

// Each case makes one write land mid-read, once. The read must notice, start
// over, and return the policy as it is after the write.
func TestReadRetriesWhenThePolicyChangesMidRead(t *testing.T) {
	cases := map[string]struct {
		pageCap int
		// Runs once, before the n-th call of its kind.
		onList, onGetRule func(t *testing.T, c *mockapi.Client)
		want              string
	}{
		"rule inserted between pages repeats a row": {
			pageCap: 2,
			onList: func(t *testing.T, c *mockapi.Client) {
				if _, err := c.CreateRule(pol, mockapi.RuleInput{Name: "new", Action: "allow"}, &mockapi.Placement{Where: mockapi.Top}); err != nil {
					t.Fatal(err)
				}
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
				if err := c.Move(pol, []mockapi.Move{{Subject: idOf(t, c, "b"), Target: mockapi.Placement{Where: mockapi.Top, SectionID: idOf(t, c, "T")}}}); err != nil {
					t.Fatal(err)
				}
			},
			want: "a=allow,[S:x=block,y=allow],[T:b=allow],c=allow",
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

func TestReadGivesUpWhenThePolicyNeverSettles(t *testing.T) {
	c := newClient(t, 2)
	seed(t, c)
	spy := &spyAPI{API: c}
	n := 0
	spy.beforeList = func(cursor string) {
		// A write between two pages of every attempt.
		if cursor != "" {
			n++
			if _, err := c.CreateRule(pol, mockapi.RuleInput{Name: fmt.Sprintf("r%d", n), Action: "allow"}, &mockapi.Placement{Where: mockapi.Top}); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, err := policytree.Read(spy, pol)
	if !errors.Is(err, policytree.ErrChangedWhileReading) {
		t.Errorf("got %v", err)
	}
}
