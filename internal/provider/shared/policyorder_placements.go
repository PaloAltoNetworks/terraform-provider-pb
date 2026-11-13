// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// PlacementTypes are the value types of `placements`, which depend on the type of a rule's content. The content is what the plan shows for a rule, without its tf_name and position.
type PlacementTypes struct {
	Content   types.ObjectType
	Entry     types.ObjectType
	Placement types.ObjectType
}

// NewPlacementTypes builds the types of a `placements` map whose rules have the given content.
func NewPlacementTypes(content types.ObjectType) PlacementTypes {
	entry := types.ObjectType{AttrTypes: map[string]attr.Type{
		"position": types.Int64Type, "item_id": types.StringType, "content": content,
	}}
	placement := types.ObjectType{AttrTypes: map[string]attr.Type{
		"kind": types.StringType, "position": types.Int64Type, "item_id": types.StringType,
		"title": types.StringType, "content": content, "rules": types.MapType{ElemType: entry},
	}}
	return PlacementTypes{Content: content, Entry: entry, Placement: placement}
}

// MapType is the type of the `placements` attribute.
func (t PlacementTypes) MapType() types.MapType { return types.MapType{ElemType: t.Placement} }

func (t PlacementTypes) entry(id types.String, pos types.Int64, content types.Object) types.Object {
	return types.ObjectValueMust(t.Entry.AttrTypes, map[string]attr.Value{"position": pos, "item_id": id, "content": content})
}

func (t PlacementTypes) placement(kind string, id types.String, pos types.Int64, title types.String, content types.Object, rules types.Map) types.Object {
	return types.ObjectValueMust(t.Placement.AttrTypes, map[string]attr.Value{
		"kind": types.StringValue(kind), "position": pos, "item_id": id, "title": title, "content": content, "rules": rules,
	})
}

func (t PlacementTypes) nullContent() types.Object { return types.ObjectNull(t.Content.AttrTypes) }

func (t PlacementTypes) nullRules() types.Map { return types.MapNull(t.Entry) }

// EmptyUnlisted is an `unlisted` map with nothing in it.
func EmptyUnlisted() types.Map { return types.MapValueMust(types.StringType, map[string]attr.Value{}) }

// PriorItem is one item the prior `placements` hold.
type PriorItem struct {
	ID   string
	Kind string
	// Key is the key in placements, and Name is the key without a `#id` suffix.
	Key  string
	Name string
	// Container is "" for the top level, else the name of the section.
	Container string
	// Pos is the position the state says. The server knows none of it.
	Pos     types.Int64
	Title   string
	Content types.Object
}

// PlacementIndex is the prior `placements` indexed for lookups.
type PlacementIndex struct {
	Placed      map[string]bool
	ByID        map[string]PriorItem
	ByContainer map[string]map[string]PriorItem
}

func newPlacementIndex() PlacementIndex {
	return PlacementIndex{Placed: map[string]bool{}, ByID: map[string]PriorItem{}, ByContainer: map[string]map[string]PriorItem{}}
}

// IndexPlacements indexes a `placements` map, which may be null or unknown.
func IndexPlacements(m types.Map) PlacementIndex {
	ix := newPlacementIndex()
	if m.IsNull() || m.IsUnknown() {
		return ix
	}
	add := func(container, key string, o types.Object) {
		attrs := o.Attributes()
		id, ok := knownString(attrs["item_id"])
		if !ok {
			return
		}
		kind, ok := knownString(attrs["kind"])
		if !ok {
			kind = OrderKindRule
		}
		it := PriorItem{ID: id, Key: key, Name: baseName(key), Kind: kind, Container: container, Pos: int64Of(attrs["position"])}
		it.Title, _ = knownString(attrs["title"])
		if c, ok := attrs["content"].(types.Object); ok {
			it.Content = c
		}
		ix.Placed[id] = true
		ix.ByID[id] = it
		if ix.ByContainer[container] == nil {
			ix.ByContainer[container] = map[string]PriorItem{}
		}
		ix.ByContainer[container][it.Name] = it
	}
	for key, v := range m.Elements() {
		o, ok := v.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		add("", key, o)
		if kind, _ := knownString(o.Attributes()["kind"]); kind != OrderKindSection {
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

// baseName is a placements key without the `#id` suffix that tells apart two live items of one name.
func baseName(key string) string {
	if i := strings.IndexByte(key, '#'); i >= 0 {
		return key[:i]
	}
	return key
}

// Carry is the id the container already has for this name in this container. A rule that is not in that container but is, under that name, the only rule the policy has moved between containers, and keeps its id.
func (ix PlacementIndex) Carry(container, name, kind string) (string, bool) {
	if it, ok := ix.ByContainer[container][name]; ok && it.Kind == kind {
		return it.ID, true
	}
	if kind != OrderKindRule {
		return "", false
	}
	var found []PriorItem
	for _, it := range ix.ByID {
		if it.Kind == OrderKindRule && it.Name == name {
			found = append(found, it)
		}
	}
	if len(found) == 1 {
		return found[0].ID, true
	}
	return "", false
}

// OrderNode is an element with its id resolved: the id carried from the state or, after an apply, assigned by the server.
type OrderNode struct {
	Element OrderElement
	ID      types.String
	Name    string
	Kind    string
	Pos     int64
	// Title is a section's name.
	Title types.String
	// Content is what a rule is planned to be, without its tf_name and position. The resource fills it, from the dry run or from the configuration.
	Content  types.Object
	Children []OrderNode
}

// ResolvedID returns the node's id, or "" while it is unknown.
func (n OrderNode) ResolvedID() string {
	if n.ID.IsNull() || n.ID.IsUnknown() {
		return ""
	}
	return n.ID.ValueString()
}

// CarryFunc finds the id the state has for a name in a container.
type CarryFunc func(container, name, kind string) (string, bool)

// BuildOrderNodes resolves the elements of one container. complete is false while a name or a position is not known yet, which leaves placements unknown.
func BuildOrderNodes(els []OrderElement, container string, carry CarryFunc) (nodes []OrderNode, complete bool) {
	complete = true
	for _, e := range els {
		name, nameKnown := e.name()
		pos, posKnown := e.position()
		if e.Unknown || e.Count != 1 || !nameKnown || !posKnown {
			complete = false
			continue
		}
		n := OrderNode{Element: e, Name: name, Kind: e.Kind, Pos: pos, Title: e.Title, Content: e.Object}
		if id, ok := carry(container, name, e.Kind); ok {
			n.ID = types.StringValue(id)
		} else {
			n.ID = types.StringUnknown()
		}
		if e.Kind == OrderKindSection {
			children, ok := BuildOrderNodes(e.Children, name, carry)
			n.Children = children
			complete = complete && ok
		}
		nodes = append(nodes, n)
	}
	return nodes, complete
}

func cloneNodes(in []OrderNode) []OrderNode {
	out := make([]OrderNode, len(in))
	for i, n := range in {
		out[i] = n
		out[i].Children = cloneNodes(n.Children)
	}
	return out
}

// idsOf is every known id of the nodes, nested ones included.
func idsOf(nodes []OrderNode) map[string]bool {
	out := map[string]bool{}
	for _, n := range nodes {
		if id := n.ResolvedID(); id != "" {
			out[id] = true
		}
		for id := range idsOf(n.Children) {
			out[id] = true
		}
	}
	return out
}

// PlacementsOf is the `placements` of a container, which is what the plan shows.
func (t PlacementTypes) PlacementsOf(nodes []OrderNode, complete bool) types.Map {
	if !complete {
		return types.MapUnknown(t.Placement)
	}
	vals := map[string]attr.Value{}
	for _, n := range nodes {
		switch n.Kind {
		case OrderKindRule:
			vals[n.Name] = t.placement(OrderKindRule, n.ID, types.Int64Value(n.Pos), types.StringNull(), n.Content, t.nullRules())
		case OrderKindSection:
			rules := map[string]attr.Value{}
			for _, child := range n.Children {
				rules[child.Name] = t.entry(child.ID, types.Int64Value(child.Pos), child.Content)
			}
			vals[n.Name] = t.placement(OrderKindSection, n.ID, types.Int64Value(n.Pos), n.Title, t.nullContent(),
				types.MapValueMust(t.Entry, rules))
		}
	}
	return types.MapValueMust(t.Placement, vals)
}

// longestIncreasing is the indexes of a longest strictly increasing run of v, not necessarily next to each other.
func longestIncreasing(v []int64) []int {
	var tails []int
	prev := make([]int, len(v))
	for i, x := range v {
		k := sort.Search(len(tails), func(j int) bool { return v[tails[j]] >= x })
		prev[i] = -1
		if k > 0 {
			prev[i] = tails[k-1]
		}
		if k == len(tails) {
			tails = append(tails, i)
		} else {
			tails[k] = i
		}
	}
	var out []int
	if len(tails) > 0 {
		for i := tails[len(tails)-1]; i >= 0; i = prev[i] {
			out = append(out, i)
		}
	}
	slices.Reverse(out)
	return out
}

// orderMember is one live item of a container.
type orderMember struct {
	id, name, kind string
}

// containerMembers lists the live members of one container: "" is the top level.
func containerMembers(t LiveTree, sectionID string) []orderMember {
	var out []orderMember
	if sectionID == "" {
		for _, it := range t.Items {
			if it.Section != nil {
				out = append(out, orderMember{it.Section.ID, it.Section.Name, OrderKindSection})
			} else {
				out = append(out, orderMember{it.Rule.ID, it.Rule.Name, OrderKindRule})
			}
		}
		return out
	}
	if s := t.Section(sectionID); s != nil {
		for _, r := range s.Rules {
			out = append(out, orderMember{r.ID, r.Name, OrderKindRule})
		}
	}
	return out
}

// positionsFor is the position each placed member of a container gets in `placements`. A member in the longest run whose state positions already increase keeps its state position. A member out of that run was moved outside Terraform and gets a position between the members around it, or none when no whole number is free. On import there is no state and members are numbered 10, 20, 30. The server's positions say nothing about the sparse numbers of the configuration, which live only in the state. container is "" for the top level, else the name of the section.
func positionsFor(members []orderMember, ix PlacementIndex, container string, importing bool) map[string]types.Int64 {
	out := map[string]types.Int64{}
	var placed []orderMember
	for _, m := range members {
		if importing || ix.Placed[m.id] {
			placed = append(placed, m)
		}
	}
	if importing {
		for i, m := range placed {
			out[m.id] = types.Int64Value(int64(i+1) * 10)
		}
		return out
	}

	var at []int
	var vals []int64
	for i, m := range placed {
		if it := ix.ByID[m.id]; it.Container == container && !it.Pos.IsNull() && !it.Pos.IsUnknown() {
			at, vals = append(at, i), append(vals, it.Pos.ValueInt64())
		}
	}
	kept := map[int]bool{}
	for _, k := range longestIncreasing(vals) {
		kept[at[k]] = true
		out[placed[at[k]].id] = types.Int64Value(vals[k])
	}

	lower := int64(0)
	for i := 0; i < len(placed); {
		if kept[i] {
			lower = out[placed[i].id].ValueInt64()
			i++
			continue
		}
		j := i
		for j < len(placed) && !kept[j] {
			j++
		}
		var upper int64
		if j < len(placed) {
			upper = out[placed[j].id].ValueInt64()
		}
		for n, m := range placed[i:j] {
			out[m.id] = between(lower, upper, j < len(placed), n+1, j-i)
		}
		i = j
	}
	return out
}

// between is the j-th of k positions strictly between lower and upper, or one step of 10 after lower when there is no upper.
func between(lower, upper int64, hasUpper bool, j, k int) types.Int64 {
	if !hasUpper {
		return types.Int64Value(lower + int64(j)*10)
	}
	if upper-lower < int64(k)+1 {
		return types.Int64Null()
	}
	return types.Int64Value(lower + (upper-lower)*int64(j)/int64(k+1))
}

// ReadRuleFunc reads a live rule's content, in the shape `placements` holds.
type ReadRuleFunc func(id string) (types.Object, error)

// FromLive rebuilds a container's `placements` and `unlisted` from the live policy. Each item the prior state places takes its content from the server, but keeps its key and, where it has not moved, its position. An item that is no longer in the container is dropped, so the plan shows it being put back. A live member the prior state does not place is unlisted. A null prior means import: every live member is placed, keyed by its name.
func (t PlacementTypes) FromLive(tree LiveTree, containerID string, prior types.Map, read ReadRuleFunc) (placements, unlisted types.Map, err error) {
	live := containerMembers(tree, containerID)
	ix := IndexPlacements(prior)
	importing := prior.IsNull() || prior.IsUnknown()
	vals := map[string]attr.Value{}
	listed := map[string]bool{}
	unl := map[string]attr.Value{}

	put := func(into map[string]attr.Value, id, name string, v attr.Value) {
		key := name
		if it, ok := ix.ByID[id]; ok {
			key = it.Key
		}
		if _, taken := into[key]; taken {
			key = baseName(key) + "#" + id
		}
		into[key] = v
	}

	top := positionsFor(live, ix, "", importing)
	for _, m := range live {
		if !importing && !ix.Placed[m.id] {
			continue
		}
		listed[m.id] = true
		id := types.StringValue(m.id)
		switch m.kind {
		case OrderKindRule:
			content, err := read(m.id)
			if err != nil {
				return types.Map{}, types.Map{}, fmt.Errorf("reading rule %s: %w", m.id, err)
			}
			put(vals, m.id, m.name, t.placement(OrderKindRule, id, top[m.id], types.StringNull(), content, t.nullRules()))
		case OrderKindSection:
			sec := tree.Section(m.id)
			if sec == nil {
				continue
			}
			inside := positionsFor(containerMembers(tree, m.id), ix, ix.ByID[m.id].Name, importing)
			rules := map[string]attr.Value{}
			for _, r := range sec.Rules {
				if !importing && !ix.Placed[r.ID] {
					unl[r.ID] = types.StringValue(fmt.Sprintf("rule %s (in section %s)", r.Name, m.name))
					continue
				}
				listed[r.ID] = true
				content, err := read(r.ID)
				if err != nil {
					return types.Map{}, types.Map{}, fmt.Errorf("reading rule %s: %w", r.ID, err)
				}
				put(rules, r.ID, r.Name, t.entry(types.StringValue(r.ID), inside[r.ID], content))
			}
			put(vals, m.id, m.name, t.placement(OrderKindSection, id, top[m.id], types.StringValue(sec.Name), t.nullContent(),
				types.MapValueMust(t.Entry, rules)))
		}
	}
	for _, m := range live {
		if listed[m.id] {
			continue
		}
		unl[m.id] = types.StringValue(m.kind + " " + m.name)
		if m.kind == OrderKindSection {
			for _, r := range tree.Section(m.id).Rules {
				unl[r.ID] = types.StringValue(fmt.Sprintf("rule %s (in section %s)", r.Name, m.name))
			}
		}
	}
	return types.MapValueMust(t.Placement, vals), types.MapValueMust(types.StringType, unl), nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// OrderStrays is what the next apply deletes: the prior state's unlisted items, less any the configuration now lists.
func OrderStrays(unlisted types.Map, planned map[string]bool) map[string]string {
	out := map[string]string{}
	if unlisted.IsNull() || unlisted.IsUnknown() {
		return out
	}
	for id, v := range unlisted.Elements() {
		if planned[id] {
			continue
		}
		s, _ := knownString(v)
		out[id] = s
	}
	return out
}

// PlannedIDs is every known id of the nodes, nested ones included.
func PlannedIDs(nodes []OrderNode) map[string]bool { return idsOf(nodes) }

// WarnStrays names what apply deletes from a container because the configuration does not list it.
func WarnStrays(gone map[string]string, display string) diag.Diagnostics {
	var d diag.Diagnostics
	if len(gone) == 0 {
		return d
	}
	var deleting []string
	for _, id := range sortedKeys(gone) {
		deleting = append(deleting, fmt.Sprintf("%s (%s)", gone[id], id))
	}
	d.AddWarning("Apply deletes items this configuration does not list",
		fmt.Sprintf("%s holds items it does not list, for example made in the UI. Apply deletes them:\n  %s",
			display, strings.Join(deleting, "\n  ")))
	return d
}

// OwnedIDs is every id a container placed, plus the unlisted items it found, which it owns too.
func OwnedIDs(placements, unlisted types.Map) map[string]bool {
	out := map[string]bool{}
	for id := range IndexPlacements(placements).Placed {
		out[id] = true
	}
	if !unlisted.IsNull() && !unlisted.IsUnknown() {
		for id := range unlisted.Elements() {
			out[id] = true
		}
	}
	return out
}
