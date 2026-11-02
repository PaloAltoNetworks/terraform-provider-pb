// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"errors"
	"fmt"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
	"example.com/terraform-provider-orderpoc/internal/writeretry"
)

// Everything a container lists is its own: it creates, updates and deletes it.
// An item has no id in the configuration, so its id is carried from the state
// by name and is unknown for a new name. The name exists only in Terraform, as
// the key of `placements`, and is the identity: renaming deletes and creates.

// ---------------------------------------------------------------- the prior state

// priorItem is one item a container's prior placements hold.
type priorItem struct {
	id, kind  string
	key, name string // the key in `placements`, and the key without a `#id` suffix
	container string // "" for the top level, else the section's name
	// What the state says about it. The server knows none of position.
	pos         types.Int64
	description string
	enabled     bool   // rules
	action      string // rules
}

type placementIndex struct {
	placed      map[string]bool                 // every id placed, nested ones included
	byID        map[string]priorItem            //
	byContainer map[string]map[string]priorItem // container ("" or a section's name) -> item name -> item
}

func newPlacementIndex() placementIndex {
	return placementIndex{placed: map[string]bool{}, byID: map[string]priorItem{}, byContainer: map[string]map[string]priorItem{}}
}

func indexPlacements(m types.Map) placementIndex {
	ix := newPlacementIndex()
	if m.IsNull() || m.IsUnknown() {
		return ix
	}
	add := func(container, key string, o types.Object) {
		a := o.Attributes()
		id, ok := str(a["item_id"])
		if !ok {
			return
		}
		kind, ok := str(a["kind"])
		if !ok {
			kind = kindRule // a section's rules are entries without a kind
		}
		name := baseName(key)
		it := priorItem{id: id, key: key, name: name, kind: kind, container: container, enabled: true, pos: i64(a["position"])}
		it.description, _ = str(a["description"])
		it.action, _ = str(a["action"])
		if b, ok := a["enabled"].(types.Bool); ok && !b.IsNull() && !b.IsUnknown() {
			it.enabled = b.ValueBool()
		}
		ix.placed[id] = true
		ix.byID[id] = it
		if ix.byContainer[container] == nil {
			ix.byContainer[container] = map[string]priorItem{}
		}
		ix.byContainer[container][name] = it
	}
	// A section's name is its key in the map unless two items shared it; the
	// real name is what the children are filed under.
	for key, v := range m.Elements() {
		o, ok := v.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		add("", key, o)
		kind, _ := str(o.Attributes()["kind"])
		if kind != kindSection {
			continue
		}
		if rules, ok := o.Attributes()["rules"].(types.Map); ok && !rules.IsNull() && !rules.IsUnknown() {
			for rk, rv := range rules.Elements() {
				if ro, ok := rv.(types.Object); ok && !ro.IsNull() && !ro.IsUnknown() {
					add(baseName(key), rk, ro)
				}
			}
		}
	}
	return ix
}

// baseName is a placements key without the `#id` suffix that tells apart two
// live items of one name.
func baseName(key string) string {
	for i := 0; i < len(key); i++ {
		if key[i] == '#' {
			return key[:i]
		}
	}
	return key
}

// carry is the id the container already has for this name in this container.
// A rule that is not in that container but is, under that name, the only rule
// the container has moved between its sections, and keeps its id.
func (ix placementIndex) carry(container, name, kind string) (string, bool) {
	if it, ok := ix.byContainer[container][name]; ok && it.kind == kind {
		return it.id, true
	}
	if kind != kindRule {
		return "", false
	}
	var found []priorItem
	for _, it := range ix.byID {
		if it.kind == kindRule && it.name == name {
			found = append(found, it)
		}
	}
	if len(found) == 1 {
		return found[0].id, true
	}
	return "", false
}

// ---------------------------------------------------------------- nodes

// node is an item with its id resolved: an element of the configuration, plus
// the id carried from the state or, after an apply, assigned by the server.
type node struct {
	el       element
	id       types.String
	name     string
	kind     string
	pos      int64
	children []node
}

func nodeID(n node) string {
	if n.id.IsNull() || n.id.IsUnknown() {
		return ""
	}
	return n.id.ValueString()
}

// buildNodes resolves the elements of one container. complete is false while a
// name or a position is not known yet, which leaves placements unknown.
func buildNodes(els []element, container string, carry func(container, name, kind string) (string, bool)) (nodes []node, complete bool) {
	complete = true
	for _, e := range els {
		name, nok := e.itemName()
		pos, pok := e.position()
		if e.unknown || e.count != 1 || !nok || !pok {
			complete = false
			continue
		}
		n := node{el: e, name: name, kind: e.which, pos: pos}
		if id, ok := carry(container, name, e.which); ok {
			n.id = types.StringValue(id)
		} else {
			n.id = types.StringUnknown()
		}
		if e.which == kindSection {
			cs, ok := buildNodes(e.children, name, carry)
			n.children = cs
			complete = complete && ok
		}
		nodes = append(nodes, n)
	}
	return nodes, complete
}

func cloneNodes(in []node) []node {
	out := make([]node, len(in))
	for i, n := range in {
		out[i] = n
		out[i].children = cloneNodes(n.children)
	}
	return out
}

// idsOf is every known id of the nodes, nested ones included.
func idsOf(nodes []node) map[string]bool {
	out := map[string]bool{}
	for _, n := range nodes {
		if id := nodeID(n); id != "" {
			out[id] = true
		}
		for id := range idsOf(n.children) {
			out[id] = true
		}
	}
	return out
}

func enabledOf(b types.Bool) types.Bool {
	if b.IsNull() {
		return types.BoolValue(true)
	}
	return b
}

// placementsOf is the `placements` of a container: what the plan shows.
func placementsOf(nodes []node, complete bool) types.Map {
	if !complete {
		return types.MapUnknown(placementType)
	}
	vals := map[string]attr.Value{}
	for _, n := range nodes {
		switch n.kind {
		case kindRule:
			vals[n.name] = placementOf(kindRule, n.id, types.Int64Value(n.pos), n.el.description, enabledOf(n.el.enabled), n.el.action, nullRules)
		case kindSection:
			rules := map[string]attr.Value{}
			for _, ch := range n.children {
				rules[ch.name] = objectOf(ruleEntryType, map[string]attr.Value{
					"position": types.Int64Value(ch.pos), "item_id": ch.id,
					"description": ch.el.description, "enabled": enabledOf(ch.el.enabled), "action": ch.el.action,
				})
			}
			vals[n.name] = placementOf(kindSection, n.id, types.Int64Value(n.pos), n.el.description, types.BoolNull(), types.StringNull(),
				types.MapValueMust(ruleEntryType, rules))
		}
	}
	return types.MapValueMust(placementType, vals)
}

func wantsOfNodes(nodes []node) []want {
	out := make([]want, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, want{id: nodeID(n), name: n.name, kind: n.kind, pos: n.pos})
	}
	return out
}

// ---------------------------------------------------------------- applying

func textOf(s types.String) string {
	if s.IsNull() || s.IsUnknown() {
		return ""
	}
	return s.ValueString()
}

func ruleInput(n node) mockapi.RuleInput {
	enabled := true
	if b := n.el.enabled; !b.IsNull() && !b.IsUnknown() {
		enabled = b.ValueBool()
	}
	return mockapi.RuleInput{Description: textOf(n.el.description), Enabled: enabled, Action: textOf(n.el.action)}
}

func sectionInput(n node) mockapi.SectionInput {
	return mockapi.SectionInput{Description: textOf(n.el.description)}
}

// createRule creates a rule directly at its position, so it is never live
// anywhere else. When another item still holds the position (one moving away
// in this apply), it is created at a free position at the end and the
// placement that follows moves it into place.
func createRule(c *mockapi.Client, policy, container string, in mockapi.RuleInput, pos int64) (mockapi.Rule, error) {
	var created mockapi.Rule
	err := writeretry.Do(func() (err error) {
		created, err = c.CreateRuleAt(policy, in, container, &pos)
		return err
	})
	if errors.Is(err, mockapi.ErrPositionTaken) {
		err = park(c, policy, container, func(temp int64) (err error) {
			created, err = c.CreateRuleAt(policy, in, container, &temp)
			return err
		})
	}
	return created, err
}

func createSection(c *mockapi.Client, policy string, in mockapi.SectionInput, pos int64) (mockapi.Section, error) {
	var created mockapi.Section
	err := writeretry.Do(func() (err error) {
		created, err = c.CreateSectionAt(policy, in, &pos)
		return err
	})
	if errors.Is(err, mockapi.ErrPositionTaken) {
		err = park(c, policy, "", func(temp int64) (err error) {
			created, err = c.CreateSectionAt(policy, in, &temp)
			return err
		})
	}
	return created, err
}

type ruleAt struct {
	n         *node
	container string
}

// applyTree makes a container hold exactly its nodes. containerID is "" for the
// top level of the policy, else the section resource's own id. prior is what
// the container placed before; gone is the unlisted items the plan showed.
//
// Order, so that no intermediate state is harmful and no item is ever live in a
// wrong place: delete what the container held and no longer lists (rules now,
// sections after placing, once they are empty); create sections, empty; update
// what changed; create rules at their final position; place every item; delete
// the sections.
//
// It returns the nodes with the ids of what it created.
func applyTree(c *mockapi.Client, policy, containerID, display string, nodes []node, prior placementIndex, gone map[string]string) ([]node, error) {
	nodes = cloneNodes(nodes)
	keep := idsOf(nodes)

	var goneRules, goneSections []string
	for id, it := range prior.byID {
		if keep[id] {
			continue
		}
		if it.kind == kindSection {
			goneSections = append(goneSections, id)
		} else {
			goneRules = append(goneRules, id)
		}
	}
	sort.Strings(goneRules)
	sort.Strings(goneSections)

	if err := deleteStrays(c, policy, containerID, gone, kindRule); err != nil {
		return nodes, err
	}
	for _, id := range goneRules {
		if err := deleteItem(c, policy, id, kindRule); err != nil {
			return nodes, err
		}
	}

	var rules []ruleAt
	for i := range nodes {
		n := &nodes[i]
		switch n.kind {
		case kindRule:
			rules = append(rules, ruleAt{n, containerID})
		case kindSection:
			if id := nodeID(*n); id == "" {
				sec, err := createSection(c, policy, sectionInput(*n), n.pos)
				if err != nil {
					return nodes, fmt.Errorf("creating section %q: %w", n.name, err)
				}
				n.id = types.StringValue(sec.ID)
			} else if it, ok := prior.byID[id]; ok && it.description != textOf(n.el.description) {
				err := writeretry.Do(func() error { _, err := c.UpdateSection(policy, id, sectionInput(*n)); return err })
				if err != nil {
					return nodes, fmt.Errorf("updating section %q: %w", n.name, err)
				}
			}
			for j := range n.children {
				rules = append(rules, ruleAt{&n.children[j], nodeID(*n)})
			}
		}
	}
	for _, r := range rules {
		in := ruleInput(*r.n)
		if id := nodeID(*r.n); id != "" {
			it, ok := prior.byID[id]
			if ok && it.description == in.Description && it.enabled == in.Enabled && it.action == in.Action {
				continue
			}
			err := writeretry.Do(func() error { _, err := c.UpdateRule(policy, id, in); return err })
			if err != nil {
				return nodes, fmt.Errorf("updating rule %q: %w", r.n.name, err)
			}
			continue
		}
		created, err := createRule(c, policy, r.container, in, r.n.pos)
		if err != nil {
			return nodes, fmt.Errorf("creating rule %q: %w", r.n.name, err)
		}
		r.n.id = types.StringValue(created.ID)
	}

	dropped := func(containerName string, now []node) map[string]bool {
		listed := idsOf(now)
		out := map[string]bool{}
		for _, it := range prior.byContainer[containerName] {
			if !listed[it.id] {
				out[it.id] = true
			}
		}
		return out
	}
	top := wantsOfNodes(nodes)
	if err := placeAll(c, policy, containerID, top, dropped("", nodes)); err != nil {
		return nodes, err
	}
	for _, n := range nodes {
		if n.kind != kindSection {
			continue
		}
		if err := placeAll(c, policy, nodeID(n), wantsOfNodes(n.children), dropped(n.name, n.children)); err != nil {
			return nodes, err
		}
	}

	if err := deleteStrays(c, policy, containerID, gone, kindSection); err != nil {
		return nodes, err
	}
	for _, id := range goneSections {
		if err := deleteItem(c, policy, id, kindSection); err != nil {
			return nodes, err
		}
	}

	if err := verifyPlaced(c, policy, containerID, top, display); err != nil {
		return nodes, err
	}
	for _, n := range nodes {
		if n.kind == kindSection {
			if err := verifyPlaced(c, policy, nodeID(n), wantsOfNodes(n.children), display+", section "+n.name); err != nil {
				return nodes, err
			}
		}
	}
	return nodes, nil
}

func deleteItem(c *mockapi.Client, policy, id, kind string) error {
	err := writeretry.Do(func() error {
		if kind == kindSection {
			return c.DeleteSection(policy, id)
		}
		return c.DeleteRule(policy, id)
	})
	if err != nil && !errors.Is(err, mockapi.ErrNotFound) {
		return fmt.Errorf("deleting %s %s: %w", kind, id, err)
	}
	return nil
}

// ownedBy is an index of the nodes whose id is known: what a failed create has
// made and must unmake.
func ownedBy(nodes []node) placementIndex {
	ix := newPlacementIndex()
	var walk func(ns []node)
	walk = func(ns []node) {
		for _, n := range ns {
			if id := nodeID(n); id != "" {
				ix.byID[id] = priorItem{id: id, name: n.name, kind: n.kind}
				ix.placed[id] = true
			}
			walk(n.children)
		}
	}
	walk(nodes)
	return ix
}

// deleteContents deletes the rules and then the sections among ids that are in
// the container, for when the container is destroyed or a create failed. ids
// are the items it placed and the ones it found unlisted.
func deleteContents(c *mockapi.Client, policy, containerID string, ids map[string]bool) error {
	if len(ids) == 0 {
		return nil
	}
	layout, err := policytree.ReadLayout(c, policy)
	if err != nil {
		return err
	}
	var rules, sections []string
	for _, m := range containerOf(layout, containerID) {
		switch m.kind {
		case kindRule:
			if ids[m.id] {
				rules = append(rules, m.id)
			}
		case kindSection:
			for _, r := range sectionRules(layout, m.id) {
				if ids[r.ID] {
					rules = append(rules, r.ID)
				}
			}
			if ids[m.id] {
				sections = append(sections, m.id)
			}
		}
	}
	sort.Strings(rules)
	sort.Strings(sections)
	for _, id := range rules {
		if err := deleteItem(c, policy, id, kindRule); err != nil {
			return err
		}
	}
	for _, id := range sections {
		if err := deleteItem(c, policy, id, kindSection); err != nil {
			return err
		}
	}
	return nil
}

// ownedIDs is every id a container placed, plus the unlisted items it found,
// which it owns too.
func ownedIDs(placements types.Map, unlisted types.Map) map[string]bool {
	out := map[string]bool{}
	for id := range indexPlacements(placements).placed {
		out[id] = true
	}
	if !unlisted.IsNull() && !unlisted.IsUnknown() {
		for id := range unlisted.Elements() {
			out[id] = true
		}
	}
	return out
}
