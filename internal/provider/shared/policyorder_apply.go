// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// OrderAPI is the part of a policy family's API the ordering uses.
type OrderAPI interface {
	// ListRows returns every row of the policy, rules and sections, in policy order.
	ListRows(ctx context.Context) ([]Item, error)
	// PutPolicyOrder sets the order of the whole policy and the section of every rule, from a list holding every item.
	PutPolicyOrder(ctx context.Context, entries []OrderEntry) error
	// PutSectionOrder sets the rules of one section. A rule listed from somewhere else moves in.
	PutSectionOrder(ctx context.Context, sectionID string, ruleIDs []string) error
}

// RuleWriter creates, updates and deletes the rules of one policy family. Create and update return the
// rule's content as it is stored after the write, which is what the state must hold; a null content
// keeps the planned one.
type RuleWriter interface {
	// CreateRule creates a rule at the bottom of its container, sectionID being "" for the top level. The ordering that follows puts it in place. When the rule was created but the call failed after that, it returns the id with the error, so the rule can be cleaned up.
	CreateRule(ctx context.Context, n OrderNode, sectionID string) (string, types.Object, error)
	UpdateRule(ctx context.Context, n OrderNode, id string) (types.Object, error)
	DeleteRule(ctx context.Context, id string) error
}

// SectionWriter creates, updates and deletes the sections of one policy family.
type SectionWriter interface {
	CreateSection(ctx context.Context, n OrderNode) (string, error)
	UpdateSection(ctx context.Context, n OrderNode, id string) error
	DeleteSection(ctx context.Context, id string) error
}

// OrderAdapter writes the rules and the sections of one policy family.
type OrderAdapter interface {
	RuleWriter
	SectionWriter
}

// OrderTarget is one policy and what it takes to write to it.
type OrderTarget struct {
	// Policy names the policy, for example "access-and-data". Writers to one policy in this process take turns.
	Policy  string
	API     OrderAPI
	Adapter OrderAdapter
	// BaselineLast keeps the last top-level rule last in every order sent: the API pins the default rule at the bottom and rejects an order that moves it.
	BaselineLast bool
}

const incompleteArray = "INCOMPLETE_ARRAY"

// orderAttempts is how many times an order is rebuilt from a fresh read after the API says it no longer matches the policy.
const orderAttempts = 5

var (
	policyLocksMu sync.Mutex
	policyLocks   = map[string]*sync.Mutex{}
)

// LockPolicy makes the caller the only writer to the policy in this process, because the API does not serialize writes to one policy, and returns the function that releases it. ApplyOrder and DeleteOrderContents take it themselves, so a caller must not hold it while calling them. A resource takes it around its own writes to the policy, such as creating the section it owns.
func LockPolicy(policy string) func() {
	policyLocksMu.Lock()
	mu := policyLocks[policy]
	if mu == nil {
		mu = &sync.Mutex{}
		policyLocks[policy] = mu
	}
	policyLocksMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func isIncompleteArray(err error) bool {
	var apiErr *client.APIError
	return errors.As(err, &apiErr) && apiErr.Code == incompleteArray
}

func sortedByPosition(nodes []OrderNode) []OrderNode {
	out := slices.Clone(nodes)
	slices.SortStableFunc(out, func(a, b OrderNode) int { return cmp.Compare(a.Pos, b.Pos) })
	return out
}

// policyOrder is the whole policy in the order the configuration wants it: its top-level items by position, each section followed by its rules by position. Whatever the configuration does not list follows, where it is, so that an item made since the plan, or a section about to be deleted, is still in the list.
func policyOrder(layout LiveTree, nodes []OrderNode, baselineLast bool) []OrderEntry {
	known := idsOf(nodes)
	emitted := map[string]bool{}
	var out []OrderEntry
	emit := func(e OrderEntry) {
		out = append(out, e)
		emitted[e.ID] = true
	}

	liveRules := map[string][]string{}
	for _, it := range layout.Items {
		if it.Section != nil {
			for _, r := range it.Section.Rules {
				liveRules[it.Section.ID] = append(liveRules[it.Section.ID], r.ID)
			}
		}
	}
	strangers := func(sectionID string) {
		for _, id := range liveRules[sectionID] {
			if !known[id] && !emitted[id] {
				emit(OrderEntry{Type: OrderEntryRule, ID: id, SectionID: sectionID})
			}
		}
	}

	for _, n := range sortedByPosition(nodes) {
		id := n.ResolvedID()
		if id == "" {
			continue
		}
		if n.Kind == OrderKindRule {
			emit(OrderEntry{Type: OrderEntryRule, ID: id})
			continue
		}
		emit(OrderEntry{Type: OrderEntrySection, ID: id})
		for _, child := range sortedByPosition(n.Children) {
			if cid := child.ResolvedID(); cid != "" {
				emit(OrderEntry{Type: OrderEntryRule, ID: cid, SectionID: id})
			}
		}
		strangers(id)
	}
	for _, it := range layout.Items {
		switch {
		case it.Section != nil && !emitted[it.Section.ID]:
			emit(OrderEntry{Type: OrderEntrySection, ID: it.Section.ID})
			strangers(it.Section.ID)
		case it.Section != nil:
		case !emitted[it.Rule.ID]:
			emit(OrderEntry{Type: OrderEntryRule, ID: it.Rule.ID})
		}
	}
	if baseline := layout.TrailingRule(); baselineLast && baseline != "" {
		if i := slices.IndexFunc(out, func(e OrderEntry) bool { return e.ID == baseline }); i >= 0 {
			out = append(append(out[:i:i], out[i+1:]...), out[i])
		}
	}
	return out
}

func orderPolicy(ctx context.Context, t OrderTarget, nodes []OrderNode) error {
	var err error
	for range orderAttempts {
		layout, readErr := ReadLiveTree(ctx, t.API)
		if readErr != nil {
			return readErr
		}
		want := policyOrder(layout, nodes, t.BaselineLast)
		if slices.Equal(want, layout.Entries()) {
			return nil
		}
		err = t.API.PutPolicyOrder(ctx, want)
		if !isIncompleteArray(err) {
			return err
		}
	}
	return fmt.Errorf("the policy kept changing while it was being put in order: %w", err)
}

// sectionOrder is the rules of a section in the order the configuration wants them, followed by the live rules of the section that it does not list.
func sectionOrder(layout LiveTree, sectionID string, nodes []OrderNode) []string {
	known := idsOf(nodes)
	var out []string
	for _, n := range sortedByPosition(nodes) {
		if id := n.ResolvedID(); id != "" {
			out = append(out, id)
		}
	}
	if s := layout.Section(sectionID); s != nil {
		for _, r := range s.Rules {
			if !known[r.ID] {
				out = append(out, r.ID)
			}
		}
	}
	return out
}

func orderSection(ctx context.Context, t OrderTarget, sectionID string, nodes []OrderNode) error {
	var err error
	for range orderAttempts {
		layout, readErr := ReadLiveTree(ctx, t.API)
		if readErr != nil {
			return readErr
		}
		want := sectionOrder(layout, sectionID, nodes)
		var live []string
		if s := layout.Section(sectionID); s != nil {
			for _, r := range s.Rules {
				live = append(live, r.ID)
			}
		}
		if slices.Equal(want, live) {
			return nil
		}
		err = t.API.PutSectionOrder(ctx, sectionID, want)
		if !isIncompleteArray(err) {
			return err
		}
	}
	return fmt.Errorf("the section kept changing while it was being put in order: %w", err)
}

// verifyOrder checks, after ordering, that the items of nodes are in the order and the sections the configuration gives. An item another container took in the same apply fails here.
func verifyOrder(ctx context.Context, t OrderTarget, containerID, display string, nodes []OrderNode) error {
	layout, err := ReadLiveTree(ctx, t.API)
	if err != nil {
		return err
	}
	names := map[string]string{}
	var want []OrderEntry
	for _, n := range sortedByPosition(nodes) {
		id := n.ResolvedID()
		names[id] = n.Name
		switch {
		case containerID != "":
			want = append(want, OrderEntry{Type: OrderEntryRule, ID: id, SectionID: containerID})
		case n.Kind == OrderKindRule:
			want = append(want, OrderEntry{Type: OrderEntryRule, ID: id})
		default:
			want = append(want, OrderEntry{Type: OrderEntrySection, ID: id})
			for _, child := range sortedByPosition(n.Children) {
				names[child.ResolvedID()] = child.Name
				want = append(want, OrderEntry{Type: OrderEntryRule, ID: child.ResolvedID(), SectionID: id})
			}
		}
	}
	var live []OrderEntry
	for _, e := range layout.Entries() {
		if _, ok := names[e.ID]; ok {
			live = append(live, e)
		}
	}
	for i, w := range want {
		if i >= len(live) || live[i] != w {
			return fmt.Errorf("%s puts %s %q (%s) at place %d of the items it lists, but it is not there after ordering: is it listed by another container too?",
				display, w.Type, names[w.ID], w.ID, i+1)
		}
	}
	return nil
}

func deleteItem(ctx context.Context, t OrderTarget, id, kind string) error {
	var err error
	if kind == OrderKindSection {
		err = t.Adapter.DeleteSection(ctx, id)
	} else {
		err = t.Adapter.DeleteRule(ctx, id)
	}
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		return fmt.Errorf("deleting %s %s: %w", kind, id, err)
	}
	return nil
}

// deleteStrays deletes the strays of one kind that are still in the container, including rules inside a stray section. Stray rules go before ordering and stray sections after: ordering first moves any rule the container lists out of a stray section, so the section is empty by then.
func deleteStrays(ctx context.Context, t OrderTarget, container string, gone map[string]string, kind string) error {
	if len(gone) == 0 {
		return nil
	}
	layout, err := ReadLiveTree(ctx, t.API)
	if err != nil {
		return err
	}
	live := map[string]string{}
	for _, m := range containerMembers(layout, container) {
		live[m.id] = m.kind
		if m.kind == OrderKindSection {
			for _, r := range layout.Section(m.id).Rules {
				live[r.ID] = OrderKindRule
			}
		}
	}
	for _, id := range sortedKeys(gone) {
		if live[id] != kind {
			continue
		}
		if err := deleteItem(ctx, t, id, kind); err != nil {
			return fmt.Errorf("%s: %w", gone[id], err)
		}
	}
	return nil
}

type ruleAt struct {
	n         *OrderNode
	container string
}

// ApplyOrder makes a container hold exactly its nodes and returns the nodes with the ids of what it created. containerID is "" for the top level of the policy, else the section resource's own id. prior is what the container placed before, and gone is the unlisted items the plan showed. Writers to the policy take turns. The writes go in an order that never leaves an item live in a wrong place: delete what is no longer listed (rules now, sections once empty), create sections empty, update what changed, create rules at the bottom of their container, put every item in place, delete the sections.
func ApplyOrder(ctx context.Context, t OrderTarget, containerID, display string, nodes []OrderNode, prior PlacementIndex, gone map[string]string) ([]OrderNode, error) {
	defer LockPolicy(t.Policy)()
	nodes = cloneNodes(nodes)
	keep := idsOf(nodes)

	var goneRules, goneSections []string
	for id, it := range prior.ByID {
		if keep[id] {
			continue
		}
		if it.Kind == OrderKindSection {
			goneSections = append(goneSections, id)
		} else {
			goneRules = append(goneRules, id)
		}
	}
	sort.Strings(goneRules)
	sort.Strings(goneSections)

	if err := deleteStrays(ctx, t, containerID, gone, OrderKindRule); err != nil {
		return nodes, err
	}
	for _, id := range goneRules {
		if err := deleteItem(ctx, t, id, OrderKindRule); err != nil {
			return nodes, err
		}
	}

	var rules []ruleAt
	for i := range nodes {
		n := &nodes[i]
		switch n.Kind {
		case OrderKindRule:
			rules = append(rules, ruleAt{n, containerID})
		case OrderKindSection:
			if err := upsertSection(ctx, t, n, prior); err != nil {
				return nodes, err
			}
			for j := range n.Children {
				rules = append(rules, ruleAt{&n.Children[j], n.ResolvedID()})
			}
		}
	}
	for _, r := range rules {
		if err := upsertRule(ctx, t, r, prior); err != nil {
			return nodes, err
		}
	}

	var err error
	if containerID == "" {
		err = orderPolicy(ctx, t, nodes)
	} else {
		err = orderSection(ctx, t, containerID, nodes)
	}
	if err != nil {
		return nodes, err
	}

	if err := deleteStrays(ctx, t, containerID, gone, OrderKindSection); err != nil {
		return nodes, err
	}
	for _, id := range goneSections {
		if err := deleteItem(ctx, t, id, OrderKindSection); err != nil {
			return nodes, err
		}
	}
	return nodes, verifyOrder(ctx, t, containerID, display, nodes)
}

func upsertSection(ctx context.Context, t OrderTarget, n *OrderNode, prior PlacementIndex) error {
	id := n.ResolvedID()
	if id == "" {
		created, err := t.Adapter.CreateSection(ctx, *n)
		if err != nil {
			return fmt.Errorf("creating section %q: %w", n.Name, err)
		}
		n.ID = types.StringValue(created)
		return nil
	}
	if it, ok := prior.ByID[id]; ok && it.Title == n.Title.ValueString() {
		return nil
	}
	if err := t.Adapter.UpdateSection(ctx, *n, id); err != nil {
		return fmt.Errorf("updating section %q: %w", n.Name, err)
	}
	return nil
}

func upsertRule(ctx context.Context, t OrderTarget, r ruleAt, prior PlacementIndex) error {
	id := r.n.ResolvedID()
	if id == "" {
		created, content, err := t.Adapter.CreateRule(ctx, *r.n, r.container)
		if created != "" {
			r.n.ID = types.StringValue(created)
		}
		if err != nil {
			return fmt.Errorf("creating rule %q: %w", r.n.Name, err)
		}
		keepStored(r.n, content)
		return nil
	}
	if it, ok := prior.ByID[id]; ok && it.Content.Equal(r.n.Content) {
		return nil
	}
	content, err := t.Adapter.UpdateRule(ctx, *r.n, id)
	if err != nil {
		return fmt.Errorf("updating rule %q: %w", r.n.Name, err)
	}
	keepStored(r.n, content)
	return nil
}

// keepStored replaces a rule's planned content with what the write left stored.
func keepStored(n *OrderNode, stored types.Object) {
	if !stored.IsNull() {
		n.Content = stored
	}
}

// DeleteOrderContents deletes the rules and then the sections among ids that are in the container, for when the container is destroyed or a create failed. ids are the items it placed and the ones it found unlisted. Writers to the policy take turns.
func DeleteOrderContents(ctx context.Context, t OrderTarget, containerID string, ids map[string]bool) error {
	if len(ids) == 0 {
		return nil
	}
	defer LockPolicy(t.Policy)()
	layout, err := ReadLiveTree(ctx, t.API)
	if err != nil {
		return err
	}
	var rules, sections []string
	for _, m := range containerMembers(layout, containerID) {
		switch m.kind {
		case OrderKindRule:
			if ids[m.id] {
				rules = append(rules, m.id)
			}
		case OrderKindSection:
			for _, r := range layout.Section(m.id).Rules {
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
		if err := deleteItem(ctx, t, id, OrderKindRule); err != nil {
			return err
		}
	}
	for _, id := range sections {
		if err := deleteItem(ctx, t, id, OrderKindSection); err != nil {
			return err
		}
	}
	return nil
}
