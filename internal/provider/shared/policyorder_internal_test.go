// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestLongestIncreasing(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []int64
		want int
	}{
		"empty":                 {nil, 0},
		"in order":              {[]int64{10, 20, 30}, 3},
		"reversed":              {[]int64{30, 20, 10}, 1},
		"one out of place":      {[]int64{20, 10, 30}, 2},
		"gaps and a late small": {[]int64{10, 30, 20, 40, 5}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			got := longestIncreasing(tc.in)
			if len(got) != tc.want {
				t.Fatalf("got %v, want a run of %d", got, tc.want)
			}
			if !slices.IsSorted(got) {
				t.Errorf("indexes are not in order: %v", got)
			}
			for i := 1; i < len(got); i++ {
				if tc.in[got[i]] <= tc.in[got[i-1]] {
					t.Errorf("values %d and %d do not increase", tc.in[got[i-1]], tc.in[got[i]])
				}
			}
		})
	}
}

type placedAt struct {
	id, container string
	pos           int64
}

func priorOf(ps ...placedAt) PlacementIndex {
	ix := newPlacementIndex()
	for _, p := range ps {
		ix.Placed[p.id] = true
		ix.ByID[p.id] = PriorItem{ID: p.id, Container: p.container, Pos: types.Int64Value(p.pos)}
	}
	return ix
}

func liveIDs(ids ...string) []orderMember {
	var out []orderMember
	for _, id := range ids {
		out = append(out, orderMember{id: id, kind: OrderKindRule})
	}
	return out
}

func render(members []orderMember, got map[string]types.Int64) string {
	var out []string
	for _, m := range members {
		p, ok := got[m.id]
		switch {
		case !ok:
			out = append(out, m.id+"=none")
		case p.IsNull():
			out = append(out, m.id+"=null")
		default:
			out = append(out, m.id+"="+p.String())
		}
	}
	return strings.Join(out, " ")
}

func TestPositionsFor(t *testing.T) {
	abc := priorOf(placedAt{"a", "", 10}, placedAt{"b", "", 20}, placedAt{"c", "", 30})

	for name, tc := range map[string]struct {
		prior     PlacementIndex
		container string
		members   []orderMember
		importing bool
		want      string
	}{
		"in the order of the state, nothing changes":          {abc, "", liveIDs("a", "b", "c"), false, "a=10 b=20 c=30"},
		"one moved earlier gets a place before its neighbour": {abc, "", liveIDs("b", "a", "c"), false, "b=5 a=10 c=30"},
		"one moved to the end goes after the last":            {abc, "", liveIDs("b", "c", "a"), false, "b=20 c=30 a=40"},
		"one moved to the start goes before the first":        {abc, "", liveIDs("c", "a", "b"), false, "c=5 a=10 b=20"},
		"a member the state does not place is left out":       {abc, "", liveIDs("u", "a", "b", "c"), false, "u=none a=10 b=20 c=30"},
		"a placed member that is gone is simply absent":       {abc, "", liveIDs("a", "c"), false, "a=10 c=30"},
		"import numbers in the live order":                    {newPlacementIndex(), "", liveIDs("x", "y", "z"), true, "x=10 y=20 z=30"},
		"no whole number free between neighbours gives none": {
			priorOf(placedAt{"a", "", 10}, placedAt{"b", "", 11}, placedAt{"c", "", 12}), "", liveIDs("a", "c", "b"), false, "a=10 c=null b=11",
		},
		"several moved into one gap are spread out": {
			priorOf(placedAt{"a", "", 10}, placedAt{"x", "S", 10}, placedAt{"y", "S", 20}, placedAt{"d", "", 40}), "",
			liveIDs("a", "x", "y", "d"), false, "a=10 x=20 y=30 d=40",
		},
		"a member from another container is placed after what is before it": {
			priorOf(placedAt{"a", "", 10}, placedAt{"x", "S", 10}), "", liveIDs("a", "x"), false, "a=10 x=20",
		},
		"all members from another container are numbered from scratch": {
			priorOf(placedAt{"x", "S", 10}, placedAt{"y", "S", 20}), "", liveIDs("x", "y"), false, "x=10 y=20",
		},
		"a section's rules are compared in the section's own scale": {
			priorOf(placedAt{"r1", "S", 10}, placedAt{"r2", "S", 20}, placedAt{"top", "", 5}), "S", liveIDs("r2", "r1"), false, "r2=5 r1=10",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := render(tc.members, positionsFor(tc.members, tc.prior, tc.container, tc.importing)); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

func idNode(id, name, kind string, pos int64, children ...OrderNode) OrderNode {
	return OrderNode{ID: types.StringValue(id), Name: name, Kind: kind, Pos: pos, Children: children}
}

func liveTree(items ...LiveItem) LiveTree { return LiveTree{Items: items} }

func liveRule(id string) LiveItem { return LiveItem{Rule: &LiveRule{ID: id, Name: id}} }

func liveSection(id string, rules ...string) LiveItem {
	s := &LiveSection{ID: id, Name: id}
	for _, r := range rules {
		s.Rules = append(s.Rules, LiveRule{ID: r, Name: r})
	}
	return LiveItem{Section: s}
}

func ids(entries []OrderEntry) string {
	var out []string
	for _, e := range entries {
		out = append(out, e.ID)
	}
	return strings.Join(out, " ")
}

func TestPolicyOrder(t *testing.T) {
	live := liveTree(liveRule("a"), liveSection("s", "x"), liveRule("late"), liveRule("base"))

	t.Run("listed items by position, sections followed by their rules", func(t *testing.T) {
		nodes := []OrderNode{
			idNode("s", "s", OrderKindSection, 5, idNode("x", "x", OrderKindRule, 20), idNode("y", "y", OrderKindRule, 10)),
			idNode("a", "a", OrderKindRule, 30),
		}
		if got, want := ids(policyOrder(live, nodes, true)), "s y x a late base"; got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	t.Run("an unlisted rule of a listed section stays in it, after the listed ones", func(t *testing.T) {
		withStranger := liveTree(liveSection("s", "x", "stranger"), liveRule("base"))
		nodes := []OrderNode{idNode("s", "s", OrderKindSection, 5, idNode("x", "x", OrderKindRule, 10))}
		got := policyOrder(withStranger, nodes, true)
		if want := "s x stranger base"; ids(got) != want {
			t.Errorf("got %s, want %s", ids(got), want)
		}
		if got[2].SectionID != "s" {
			t.Errorf("the stranger must stay in its section: %+v", got[2])
		}
	})

	t.Run("an unlisted section follows with its rules", func(t *testing.T) {
		withSection := liveTree(liveSection("gone", "g1"), liveRule("a"), liveRule("base"))
		nodes := []OrderNode{idNode("a", "a", OrderKindRule, 10)}
		if got, want := ids(policyOrder(withSection, nodes, true)), "a gone g1 base"; got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	t.Run("the baseline is last even when the configuration puts it earlier", func(t *testing.T) {
		nodes := []OrderNode{idNode("base", "base", OrderKindRule, 5), idNode("a", "a", OrderKindRule, 10)}
		if got, want := ids(policyOrder(live, nodes, true)), "a s x late base"; got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	t.Run("without BaselineLast the configuration decides", func(t *testing.T) {
		nodes := []OrderNode{idNode("base", "base", OrderKindRule, 5), idNode("a", "a", OrderKindRule, 10)}
		if got := ids(policyOrder(live, nodes, false)); !strings.HasPrefix(got, "base a") {
			t.Errorf("got %s", got)
		}
	})
}

func TestSectionOrder(t *testing.T) {
	live := liveTree(liveSection("s", "x", "stranger"), liveRule("a"))
	nodes := []OrderNode{idNode("a", "a", OrderKindRule, 20), idNode("x", "x", OrderKindRule, 10)}
	if got, want := strings.Join(sectionOrder(live, "s", nodes), " "), "x a stranger"; got != want {
		t.Errorf("a rule from elsewhere moves in, a stranger stays: got %s, want %s", got, want)
	}
}
