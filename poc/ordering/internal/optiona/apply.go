// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiona

import (
	"fmt"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
)

// apply makes the live policy match the planned tree. prior is the refreshed
// state before this apply (nil on create). Read puts every live item in state,
// so an item made outside Terraform and not declared is in prior but not in
// plan, and is deleted like any other removed item: the resource is
// authoritative over the whole policy.
func apply(c *mockapi.Client, policy string, plan policyModel, prior *policyModel) error {
	if c.Enabled(mockapi.ExtReplacePolicy) {
		_, err := c.ReplacePolicy(policy, tree(plan))
		return err
	}
	return applyCore(c, policy, plan, prior)
}

// One atomic call. Only available with the replace-policy extension.
func tree(plan policyModel) []mockapi.TreeItem {
	out := make([]mockapi.TreeItem, 0, len(plan.Item))
	for _, it := range plan.Item {
		if it.Rule != nil {
			out = append(out, mockapi.TreeItem{Rule: &mockapi.RuleSpec{ID: knownID(it.Rule.ID), RuleInput: it.Rule.input()}})
			continue
		}
		spec := &mockapi.SectionSpec{ID: knownID(it.Section.ID), SectionInput: it.Section.input()}
		for _, r := range it.Section.Rule {
			spec.Rules = append(spec.Rules, mockapi.RuleSpec{ID: knownID(r.ID), RuleInput: r.input()})
		}
		out = append(out, mockapi.TreeItem{Section: spec})
	}
	return out
}

// applyCore uses only what today's API offers. It is several calls, so a
// failure part-way leaves the policy part-applied; the order below keeps any
// intermediate state as harmless as possible:
//
//  1. Delete removed rules.
//  2. Create new sections, empty and at the bottom, where they affect nothing.
//  3. Update changed content.
//  4. One atomic move batch putting every existing item in place.
//  5. Create new rules directly in their final spot with the create-time
//     placement directive, so a new rule is never live anywhere else.
//  6. Delete removed sections, which are empty by now.
func applyCore(c *mockapi.Client, policy string, plan policyModel, prior *policyModel) error {
	// Full read: step 3 compares rule content.
	live, err := policytree.Read(c, policy)
	if err != nil {
		return err
	}
	liveRules, liveSections := index(live)

	wanted := map[string]bool{}
	for _, id := range plan.ids() {
		if id != "" {
			wanted[id] = true
		}
	}
	var removedRules, removedSections []string
	if prior != nil {
		for _, it := range prior.Item {
			if it.Rule != nil {
				if id := knownID(it.Rule.ID); !wanted[id] && liveRules[id] != nil {
					removedRules = append(removedRules, id)
				}
				continue
			}
			for _, r := range it.Section.Rule {
				if id := knownID(r.ID); !wanted[id] && liveRules[id] != nil {
					removedRules = append(removedRules, id)
				}
			}
			if id := knownID(it.Section.ID); !wanted[id] && liveSections[id] != nil {
				removedSections = append(removedSections, id)
			}
		}
	}

	// 1.
	for _, id := range removedRules {
		if err := c.DeleteRule(policy, id); err != nil {
			return err
		}
	}

	// 2. Ids are written back into plan so later steps can anchor on them.
	for i, it := range plan.Item {
		if it.Section == nil || knownID(it.Section.ID) != "" {
			continue
		}
		s, err := c.CreateSection(policy, it.Section.input(), &mockapi.Placement{Where: mockapi.Bottom})
		if err != nil {
			return err
		}
		plan.Item[i].Section.ID = typesString(s.ID)
	}

	// 3.
	for _, it := range plan.Item {
		if it.Rule != nil {
			if err := updateRule(c, policy, *it.Rule, liveRules); err != nil {
				return err
			}
			continue
		}
		if l := liveSections[knownID(it.Section.ID)]; l != nil && (l.Name != it.Section.Name.ValueString() || l.Description != it.Section.Description.ValueString()) {
			if _, err := c.UpdateSection(policy, l.ID, it.Section.input()); err != nil {
				return err
			}
		}
		for _, r := range it.Section.Rule {
			if err := updateRule(c, policy, r, liveRules); err != nil {
				return err
			}
		}
	}

	// 4. Moves need only the order, not rule content.
	live, err = policytree.ReadLayout(c, policy)
	if err != nil {
		return err
	}
	if moves := movesFor(plan, live); len(moves) > 0 {
		if len(moves) > mockapi.MaxMoves {
			return fmt.Errorf("reordering needs %d moves but the API accepts at most %d in one atomic request", len(moves), mockapi.MaxMoves)
		}
		if err := c.Move(policy, moves); err != nil {
			return err
		}
	}

	// 5.
	prev := ""
	for _, it := range plan.Item {
		if it.Rule != nil {
			id, err := ensureRule(c, policy, it.Rule, "", prev)
			if err != nil {
				return err
			}
			prev = id
			continue
		}
		sectionID := knownID(it.Section.ID)
		inner := ""
		for j := range it.Section.Rule {
			id, err := ensureRule(c, policy, &it.Section.Rule[j], sectionID, inner)
			if err != nil {
				return err
			}
			inner = id
		}
		prev = sectionID
	}

	// 6.
	for _, id := range removedSections {
		if err := c.DeleteSection(policy, id); err != nil {
			return err
		}
	}
	return nil
}

// ensureRule creates a planned rule that has no id yet, right after prev in its
// container (or at the top of it), and returns the rule's id either way.
func ensureRule(c *mockapi.Client, policy string, r *ruleModel, sectionID, prev string) (string, error) {
	if id := knownID(r.ID); id != "" {
		return id, nil
	}
	at := &mockapi.Placement{Where: mockapi.Top, SectionID: sectionID}
	if prev != "" {
		at = &mockapi.Placement{Where: mockapi.After, Anchor: prev, SectionID: sectionID}
	}
	created, err := c.CreateRule(policy, r.input(), at)
	if err != nil {
		return "", err
	}
	r.ID = typesString(created.ID)
	return created.ID, nil
}

func updateRule(c *mockapi.Client, policy string, r ruleModel, live map[string]*mockapi.Rule) error {
	l := live[knownID(r.ID)]
	if l == nil {
		return nil
	}
	in := r.input()
	if l.Name == in.Name && l.Description == in.Description && l.Enabled == in.Enabled && l.Action == in.Action {
		return nil
	}
	_, err := c.UpdateRule(policy, l.ID, in)
	return err
}

// movesFor chains every existing planned item after its planned predecessor:
// the first in each container goes to the top of it. Rules still to be created
// are skipped; step 5 puts them in place. No moves when already in order.
func movesFor(plan policyModel, live mockapi.Policy) []mockapi.Move {
	type slot struct{ id, section string }
	var want []slot
	for _, it := range plan.Item {
		if it.Rule != nil {
			if id := knownID(it.Rule.ID); id != "" {
				want = append(want, slot{id, ""})
			}
			continue
		}
		sid := knownID(it.Section.ID)
		want = append(want, slot{sid, ""})
		for _, r := range it.Section.Rule {
			if id := knownID(r.ID); id != "" {
				want = append(want, slot{id, sid})
			}
		}
	}

	var got []slot
	present := map[string]bool{}
	for _, w := range want {
		present[w.id] = true
	}
	for _, it := range live.Items {
		if present[it.ID()] {
			got = append(got, slot{it.ID(), ""})
		}
		if it.Section != nil {
			for _, r := range it.Section.Rules {
				if present[r.ID] {
					got = append(got, slot{r.ID, it.Section.ID})
				}
			}
		}
	}
	if fmt.Sprint(got) == fmt.Sprint(want) {
		return nil
	}

	moves := make([]mockapi.Move, 0, len(want))
	prev := map[string]string{} // container -> previous id placed in it
	for _, w := range want {
		target := mockapi.Placement{Where: mockapi.Top, SectionID: w.section}
		if p, ok := prev[w.section]; ok {
			target = mockapi.Placement{Where: mockapi.After, Anchor: p, SectionID: w.section}
		}
		moves = append(moves, mockapi.Move{Subject: w.id, Target: target})
		prev[w.section] = w.id
	}
	return moves
}

func index(p mockapi.Policy) (map[string]*mockapi.Rule, map[string]*mockapi.Section) {
	rules := map[string]*mockapi.Rule{}
	sections := map[string]*mockapi.Section{}
	for i := range p.Items {
		it := p.Items[i]
		if it.Rule != nil {
			rules[it.Rule.ID] = it.Rule
			continue
		}
		sections[it.Section.ID] = it.Section
		for j := range it.Section.Rules {
			rules[it.Section.Rules[j].ID] = &it.Section.Rules[j]
		}
	}
	return rules, sections
}

// deleteManaged removes every item the state lists, rules first, so sections
// are empty when their turn comes. An item created after the last refresh is
// not in state and stays.
func deleteManaged(c *mockapi.Client, policy string, state policyModel) error {
	live, err := policytree.ReadLayout(c, policy)
	if err != nil {
		return err
	}
	rules, sections := index(live)
	var sectionIDs []string
	for _, it := range state.Item {
		var rs []ruleModel
		if it.Rule != nil {
			rs = []ruleModel{*it.Rule}
		} else {
			rs = it.Section.Rule
			sectionIDs = append(sectionIDs, knownID(it.Section.ID))
		}
		for _, r := range rs {
			if rules[knownID(r.ID)] != nil {
				if err := c.DeleteRule(policy, knownID(r.ID)); err != nil {
					return err
				}
			}
		}
	}
	for _, id := range sectionIDs {
		if sections[id] != nil {
			if err := c.DeleteSection(policy, id); err != nil {
				return err
			}
		}
	}
	return nil
}
