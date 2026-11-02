// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
	"example.com/terraform-provider-orderpoc/internal/writeretry"
)

// Putting a container's items in order.
//
// The configuration's positions are sparse numbers that only say which item
// comes before which: the API never sees them. It keeps one list with
// consecutive positions and orders it in two ways:
//   - ReorderPolicy sets the order of the whole policy, and the section each
//     rule is in, from one list of every item. The policy resource uses it;
//   - ReorderSection sets the rules of one section. A section resource uses it.
//
// Both reject a list that is missing an item or names one that is not there, so
// the list is built from a fresh read, and read again if the policy changed
// meanwhile. An item the configuration does not know, for example one made in
// the UI since the plan, is kept where it is rather than dropped from the list.
// No call is made when the order is already right.

// reorderAttempts is how many times an order is rebuilt from a fresh read after
// the API says it no longer matches the policy.
const reorderAttempts = 5

// sortedByPosition is the nodes in the order the configuration puts them.
func sortedByPosition(nodes []node) []node {
	out := slices.Clone(nodes)
	slices.SortStableFunc(out, func(a, b node) int { return cmp.Compare(a.pos, b.pos) })
	return out
}

func entryOfRule(id, sectionID string) mockapi.PositionEntry {
	return mockapi.PositionEntry{Type: mockapi.TypeRule, ID: id, SectionID: sectionID}
}

func entryOfSection(id string) mockapi.PositionEntry {
	return mockapi.PositionEntry{Type: mockapi.TypeSection, ID: id}
}

// entriesOf is the whole live policy as a reorder list.
func entriesOf(layout policytree.Tree) []mockapi.PositionEntry {
	var out []mockapi.PositionEntry
	for _, it := range layout.Items {
		if it.Section == nil {
			out = append(out, entryOfRule(it.Rule.ID, ""))
			continue
		}
		out = append(out, entryOfSection(it.Section.ID))
		for _, r := range it.Section.Rules {
			out = append(out, entryOfRule(r.ID, it.Section.ID))
		}
	}
	return out
}

// policyOrder is the whole policy in the order the configuration wants it: its
// top-level items by position, each section followed by its rules by position.
// Whatever the configuration does not list follows, where it is, so that an
// item made since the plan, or a section about to be deleted, is still in the
// list.
func policyOrder(layout policytree.Tree, nodes []node) []mockapi.PositionEntry {
	known := idsOf(nodes)
	emitted := map[string]bool{}
	var out []mockapi.PositionEntry
	emit := func(e mockapi.PositionEntry) {
		out = append(out, e)
		emitted[e.ID] = true
	}

	liveRules := map[string][]string{} // section id -> its live rules, in order
	for _, it := range layout.Items {
		if it.Section != nil {
			for _, r := range it.Section.Rules {
				liveRules[it.Section.ID] = append(liveRules[it.Section.ID], r.ID)
			}
		}
	}
	// strangers emits the live rules of a section that the configuration does not
	// list: they stay in it, after the rules it does list.
	strangers := func(sectionID string) {
		for _, id := range liveRules[sectionID] {
			if !known[id] && !emitted[id] {
				emit(entryOfRule(id, sectionID))
			}
		}
	}

	for _, n := range sortedByPosition(nodes) {
		id := nodeID(n)
		if id == "" {
			continue
		}
		if n.kind == kindRule {
			emit(entryOfRule(id, ""))
			continue
		}
		emit(entryOfSection(id))
		for _, ch := range sortedByPosition(n.children) {
			if cid := nodeID(ch); cid != "" {
				emit(entryOfRule(cid, id))
			}
		}
		strangers(id)
	}
	for _, it := range layout.Items {
		switch {
		case it.Section != nil && !emitted[it.Section.ID]:
			emit(entryOfSection(it.Section.ID))
			strangers(it.Section.ID)
		case it.Section != nil:
		case !emitted[it.Rule.ID]:
			emit(entryOfRule(it.Rule.ID, ""))
		}
	}
	return out
}

// orderPolicy puts the whole policy in the order of nodes.
func orderPolicy(c *mockapi.Client, policy string, nodes []node) error {
	var err error
	for range reorderAttempts {
		var layout policytree.Tree
		if layout, err = policytree.ReadLayout(c, policy); err != nil {
			return err
		}
		want := policyOrder(layout, nodes)
		if slices.Equal(want, entriesOf(layout)) {
			return nil
		}
		err = writeretry.Do(func() error { return c.ReorderPolicy(policy, want) })
		if !errors.Is(err, mockapi.ErrOrderMismatch) {
			return err
		}
	}
	return fmt.Errorf("the policy kept changing while it was being put in order: %w", err)
}

// sectionOrder is the rules of a section in the order the configuration wants
// them, followed by the live rules of the section that it does not list.
func sectionOrder(layout policytree.Tree, sectionID string, nodes []node) []string {
	known := idsOf(nodes)
	var out []string
	for _, n := range sortedByPosition(nodes) {
		if id := nodeID(n); id != "" {
			out = append(out, id)
		}
	}
	for _, r := range sectionRules(layout, sectionID) {
		if !known[r.ID] {
			out = append(out, r.ID)
		}
	}
	return out
}

// orderSection puts the rules of one section in the order of nodes. A rule of
// nodes that is somewhere else moves into the section.
func orderSection(c *mockapi.Client, policy, sectionID string, nodes []node) error {
	var err error
	for range reorderAttempts {
		var layout policytree.Tree
		if layout, err = policytree.ReadLayout(c, policy); err != nil {
			return err
		}
		want := sectionOrder(layout, sectionID, nodes)
		var live []string
		for _, r := range sectionRules(layout, sectionID) {
			live = append(live, r.ID)
		}
		if slices.Equal(want, live) {
			return nil
		}
		err = writeretry.Do(func() error { return c.ReorderSection(policy, sectionID, want) })
		if !errors.Is(err, mockapi.ErrOrderMismatch) {
			return err
		}
	}
	return fmt.Errorf("the section kept changing while it was being put in order: %w", err)
}

// verifyOrder checks, after ordering, that the items of nodes are in the order
// and the sections the configuration gives. An item another container took in
// the same apply fails here.
func verifyOrder(c *mockapi.Client, policy, containerID, display string, nodes []node) error {
	layout, err := policytree.ReadLayout(c, policy)
	if err != nil {
		return err
	}
	names := map[string]string{}
	var want []mockapi.PositionEntry
	for _, n := range sortedByPosition(nodes) {
		names[nodeID(n)] = n.name
		if containerID != "" {
			want = append(want, entryOfRule(nodeID(n), containerID))
			continue
		}
		if n.kind == kindRule {
			want = append(want, entryOfRule(nodeID(n), ""))
			continue
		}
		want = append(want, entryOfSection(nodeID(n)))
		for _, ch := range sortedByPosition(n.children) {
			names[nodeID(ch)] = ch.name
			want = append(want, entryOfRule(nodeID(ch), nodeID(n)))
		}
	}

	var live []mockapi.PositionEntry
	for _, e := range entriesOf(layout) {
		if _, ok := names[e.ID]; ok {
			live = append(live, e)
		}
	}
	for i, w := range want {
		if i >= len(live) || live[i] != w {
			return fmt.Errorf("%s puts %s %q (%s) at place %d of the items it lists, but it is not there after ordering: "+
				"is it listed by another container too?", display, w.Type, names[w.ID], w.ID, i+1)
		}
	}
	return nil
}

// deleteStrays deletes the strays of one kind that are still in the container,
// including rules inside a stray section. The policy deletes stray rules
// before ordering, and stray sections after: ordering first moves any rule it
// lists out of a stray section, so the section is empty by then.
func deleteStrays(c *mockapi.Client, policy, container string, gone map[string]string, kind string) error {
	if len(gone) == 0 {
		return nil
	}
	layout, err := policytree.ReadLayout(c, policy)
	if err != nil {
		return err
	}
	live := map[string]string{}
	for _, m := range containerOf(layout, container) {
		live[m.id] = m.kind
		if m.kind == kindSection {
			for _, r := range sectionRules(layout, m.id) {
				live[r.ID] = kindRule
			}
		}
	}
	for _, id := range sortedKeys(gone) {
		if live[id] != kind {
			continue
		}
		err := writeretry.Do(func() error {
			if kind == kindSection {
				return c.DeleteSection(policy, id)
			}
			return c.DeleteRule(policy, id)
		})
		if err != nil && !errors.Is(err, mockapi.ErrNotFound) {
			return fmt.Errorf("deleting %s (%s): %w", gone[id], id, err)
		}
	}
	return nil
}
