// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestLongestIncreasing(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []int64
		want int // length of the longest run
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

// prior builds a placement index from "container/id=position" facts: what the
// state placed, and where.
type placed struct {
	id, container string
	pos           int64
}

func priorOf(ps ...placed) placementIndex {
	ix := newPlacementIndex()
	for _, p := range ps {
		ix.placed[p.id] = true
		ix.byID[p.id] = priorItem{id: p.id, container: p.container, pos: types.Int64Value(p.pos)}
	}
	return ix
}

func live(ids ...string) []member {
	var out []member
	for _, id := range ids {
		out = append(out, member{id: id, kind: kindRule})
	}
	return out
}

// positions renders what positionsFor gives as "a=10 b=5 c=null", in live order.
func positions(members []member, got map[string]types.Int64) string {
	var out []string
	for _, m := range members {
		p, ok := got[m.id]
		switch {
		case !ok:
			out = append(out, m.id+"=none")
		case p.IsNull():
			out = append(out, m.id+"=null")
		default:
			out = append(out, m.id+"="+types.Int64Value(p.ValueInt64()).String())
		}
	}
	return joinSpace(out)
}

func joinSpace(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += " "
		}
		out += x
	}
	return out
}

func TestPositionsFor(t *testing.T) {
	abc := priorOf(placed{"a", "", 10}, placed{"b", "", 20}, placed{"c", "", 30})

	for name, tc := range map[string]struct {
		prior     placementIndex
		container string
		members   []member
		importing bool
		want      string
	}{
		"in the order of the state, nothing changes": {abc, "", live("a", "b", "c"), false, "a=10 b=20 c=30"},
		// Either b or a is "the one that moved". The longest run is a, c, so b is, and sits between nothing and a.
		"one moved earlier gets a place before its neighbour": {abc, "", live("b", "a", "c"), false, "b=5 a=10 c=30"},
		"one moved to the end goes after the last":            {abc, "", live("b", "c", "a"), false, "b=20 c=30 a=40"},
		"one moved to the start goes before the first":        {abc, "", live("c", "a", "b"), false, "c=5 a=10 b=20"},
		"a member the state does not place is left out":       {abc, "", live("u", "a", "b", "c"), false, "u=none a=10 b=20 c=30"},
		"a placed member that is gone is simply absent":       {abc, "", live("a", "c"), false, "a=10 c=30"},
		"import numbers in the live order":                    {newPlacementIndex(), "", live("x", "y", "z"), true, "x=10 y=20 z=30"},
		"no whole number free between neighbours gives none": {
			priorOf(placed{"a", "", 10}, placed{"b", "", 11}, placed{"c", "", 12}), "", live("a", "c", "b"), false, "a=10 c=null b=11",
		},
		"several moved into one gap are spread out": {
			priorOf(placed{"a", "", 10}, placed{"x", "S", 10}, placed{"y", "S", 20}, placed{"d", "", 40}), "",
			live("a", "x", "y", "d"), false, "a=10 x=20 y=30 d=40",
		},
		"a member from another container is placed after what is before it": {
			priorOf(placed{"a", "", 10}, placed{"x", "S", 10}), "", live("a", "x"), false, "a=10 x=20",
		},
		"all members from another container are numbered from scratch": {
			priorOf(placed{"x", "S", 10}, placed{"y", "S", 20}), "", live("x", "y"), false, "x=10 y=20",
		},
		"a section's rules are compared in the section's own scale": {
			priorOf(placed{"r1", "S", 10}, placed{"r2", "S", 20}, placed{"top", "", 5}), "S", live("r2", "r1"), false, "r2=5 r1=10",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := positions(tc.members, positionsFor(tc.members, tc.prior, tc.container, tc.importing))
			if got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}
