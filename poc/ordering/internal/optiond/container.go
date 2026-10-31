// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// A container is one scope of positions: a section's rules, or the top level
// (top-level rules and sections). orderpoc_section_d and orderpoc_policy_d
// each own one, and share everything in this file.
//
// The configuration lists members as `{ id = <resource>, position = N }`.
// Terraform converts the resource to the item type, dropping every other
// attribute, so ids are never typed and the name is known at plan time even
// when the id is not. The reference is called `id` because the plan prints an
// unchanged attribute named id (or name, or tags) in full: a position change
// then shows which item moved. Under any other name it is hidden.

const (
	kindRule    = "rule"
	kindSection = "section"
)

var itemType = types.ObjectType{AttrTypes: map[string]attr.Type{
	"id": types.StringType, "name": types.StringType, "policy": types.StringType, "type": types.StringType,
}}

var entryType = types.ObjectType{AttrTypes: map[string]attr.Type{
	"id": itemType, "position": types.Int64Type,
}}

// itemsAttr is a plain list of objects, not a nested attribute: Terraform
// diffs a nested attribute's elements index by index, so one insert would
// rewrite every later element (option A's ripple), while a plain list is
// diffed by matching elements and an insert shows as one new element.
func itemsAttr(desc string) schema.ListAttribute {
	return schema.ListAttribute{MarkdownDescription: desc, ElementType: entryType}
}

func unlistedAttr() schema.MapAttribute {
	return schema.MapAttribute{
		MarkdownDescription: "Id to description of live items in this container that the configuration does not " +
			"list, for example made in the UI. The next apply deletes them.",
		ElementType: types.StringType,
		Computed:    true,
	}
}

func emptyMap() types.Map { return types.MapValueMust(types.StringType, map[string]attr.Value{}) }

// element is one entry of a container list, as written. Every part can be
// unknown at plan time; the id is, for an item created in the same apply.
type element struct {
	id, name, policy, kind string
	idOK, nameOK           bool
	policyOK, kindOK       bool
	pos                    int64
	posOK                  bool
	index                  int
}

func str(v attr.Value) (string, bool) {
	s, ok := v.(types.String)
	if !ok || s.IsNull() || s.IsUnknown() {
		return "", false
	}
	return s.ValueString(), true
}

func elements(l types.List) []element {
	var out []element
	for i, v := range l.Elements() {
		e := element{index: i}
		o, ok := v.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			out = append(out, e)
			continue
		}
		if p, ok := o.Attributes()["position"].(types.Int64); ok && !p.IsNull() && !p.IsUnknown() {
			e.pos, e.posOK = p.ValueInt64(), true
		}
		if it, ok := o.Attributes()["id"].(types.Object); ok && !it.IsNull() && !it.IsUnknown() {
			a := it.Attributes()
			e.id, e.idOK = str(a["id"])
			e.name, e.nameOK = str(a["name"])
			e.policy, e.policyOK = str(a["policy"])
			e.kind, e.kindOK = str(a["type"])
		}
		out = append(out, e)
	}
	return out
}

// label names an element by its index, and by its item's name when known: at
// validation time a reference to a resource is not evaluated yet.
func (e element) label() string {
	if e.nameOK {
		return fmt.Sprintf("element %d (%q)", e.index, e.name)
	}
	return fmt.Sprintf("element %d", e.index)
}

// knownIDs is every known id in a container list.
func knownIDs(l types.List) map[string]bool {
	out := map[string]bool{}
	for _, e := range elements(l) {
		if e.idOK {
			out[e.id] = true
		}
	}
	return out
}

func entryValue(id, name, policy, kind string, pos int64) attr.Value {
	item := types.ObjectValueMust(itemType.AttrTypes, map[string]attr.Value{
		"id": types.StringValue(id), "name": types.StringValue(name), "policy": types.StringValue(policy), "type": types.StringValue(kind),
	})
	return types.ObjectValueMust(entryType.AttrTypes, map[string]attr.Value{"id": item, "position": types.Int64Value(pos)})
}

// validate checks one container list on its own: at plan time every value is
// known, so nothing here waits for apply. kinds is what the container may
// hold.
func validate(l types.List, policy types.String, kinds ...string) diag.Diagnostics {
	var d diag.Diagnostics
	if l.IsUnknown() || l.IsNull() {
		return d
	}
	els := elements(l)
	byID, byName, byPos := map[string]int{}, map[string]int{}, map[int64]int{}
	var prev *element
	for i, e := range els {
		p := path.Root("items").AtListIndex(i)
		if e.kindOK && !slices.Contains(kinds, e.kind) {
			d.AddAttributeError(p.AtName("id"), "Item of the wrong type",
				fmt.Sprintf("%s is a %s, but this container holds only %ss.", e.label(), e.kind, strings.Join(kinds, "s and ")))
		}
		if e.policyOK && !policy.IsUnknown() && !policy.IsNull() && e.policy != policy.ValueString() {
			d.AddAttributeError(p.AtName("id"), "Item of another policy",
				fmt.Sprintf("%s belongs to policy %q, not %q.", e.label(), e.policy, policy.ValueString()))
		}
		if e.idOK {
			if j, dup := byID[e.id]; dup {
				d.AddAttributeError(p, "Item listed twice", fmt.Sprintf("%s and %s are the same item.", els[j].label(), e.label()))
			}
			byID[e.id] = i
		} else if e.nameOK {
			// A new item has no id yet; the same name twice is most likely
			// the same new item written twice.
			if j, dup := byName[e.name]; dup {
				d.AddAttributeError(p, "Item listed twice", fmt.Sprintf("%s and %s are both %q.", els[j].label(), e.label(), e.name))
			}
			byName[e.name] = i
		}
		if !e.posOK {
			continue
		}
		if e.pos < 1 {
			d.AddAttributeError(p.AtName("position"), "Invalid position", fmt.Sprintf("%s has position %d; positions start at 1.", e.label(), e.pos))
			continue
		}
		if j, dup := byPos[e.pos]; dup {
			d.AddAttributeError(p.AtName("position"), "Position used twice",
				fmt.Sprintf("%s and %s both have position %d. Positions must be unique within a container.", els[j].label(), e.label(), e.pos))
			continue
		}
		byPos[e.pos] = i
		// A warning, not an error: renumbering in place is the edit that
		// reads best in the plan (one `~ position`), while moving the line
		// and its number together rewrites every element in between. So the
		// file may lag the real order, and is tidied in a separate change.
		if prev != nil && e.pos < prev.pos {
			d.AddAttributeWarning(p.AtName("position"), "Items not written in position order",
				fmt.Sprintf("%s (position %d) is written after %s (position %d). The positions set the order, so nothing is "+
					"wrong on the server, but the file no longer reads in evaluation order:\n  %s\n"+
					"Moving the lines alone, without changing their numbers, plans as a clean move and makes no API call.",
					e.label(), e.pos, prev.label(), prev.pos, expectedOrder(els)))
		}
		cur := e
		prev = &cur
	}
	return d
}

func expectedOrder(els []element) string {
	sorted := make([]element, 0, len(els))
	for _, e := range els {
		if e.posOK {
			sorted = append(sorted, e)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].pos < sorted[j].pos })
	parts := make([]string, len(sorted))
	for i, e := range sorted {
		parts[i] = fmt.Sprintf("%d %s", e.pos, e.label())
	}
	return strings.Join(parts, "\n  ")
}

// member is one live item of a container.
type member struct {
	id, name, kind string
	pos            int64
}

// containerOf lists the live members of one container: "" is the top level.
func containerOf(p mockapi.Policy, sectionID string) []member {
	var out []member
	for _, it := range p.Items {
		if sectionID == "" {
			if it.Section != nil {
				out = append(out, member{it.Section.ID, it.Section.Name, kindSection, deref(it.Section.Position)})
			} else {
				out = append(out, member{it.Rule.ID, it.Rule.Name, kindRule, deref(it.Rule.Position)})
			}
			continue
		}
		if it.Section != nil && it.Section.ID == sectionID {
			for _, r := range it.Section.Rules {
				out = append(out, member{r.ID, r.Name, kindRule, deref(r.Position)})
			}
		}
	}
	return out
}

func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func sectionRules(p mockapi.Policy, sectionID string) []mockapi.Rule {
	for _, it := range p.Items {
		if it.Section != nil && it.Section.ID == sectionID {
			return it.Section.Rules
		}
	}
	return nil
}

// fromLive rebuilds a container list from the live members. Elements keep
// the order of the prior state, which is the order they are written in; each
// takes its live name and position. An element whose item is no longer in the
// container is dropped, so the plan shows it being put back. A live member the
// prior state does not list is unlisted. prior nil means import: every live
// member is listed, in live order.
func fromLive(p mockapi.Policy, sectionID, policy string, prior types.List) (items types.List, unlisted types.Map) {
	live := containerOf(p, sectionID)
	byID := map[string]member{}
	for _, m := range live {
		byID[m.id] = m
	}
	var vals []attr.Value
	listed := map[string]bool{}
	if prior.IsNull() || prior.IsUnknown() {
		for _, m := range live {
			vals = append(vals, entryValue(m.id, m.name, policy, m.kind, m.pos))
			listed[m.id] = true
		}
	} else {
		for _, e := range elements(prior) {
			m, ok := byID[e.id]
			if !e.idOK || !ok {
				continue
			}
			vals = append(vals, entryValue(m.id, m.name, policy, m.kind, m.pos))
			listed[m.id] = true
		}
	}
	if vals == nil {
		vals = []attr.Value{}
	}
	u := map[string]attr.Value{}
	for _, m := range live {
		if listed[m.id] {
			continue
		}
		u[m.id] = types.StringValue(m.kind + " " + m.name)
		if m.kind == kindSection {
			// The rules go with an unlisted section, so they are unlisted too.
			for _, r := range sectionRules(p, m.id) {
				u[r.ID] = types.StringValue(fmt.Sprintf("rule %s (in section %s)", r.Name, m.name))
			}
		}
	}
	return types.ListValueMust(entryType, vals), types.MapValueMust(types.StringType, u)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// strays is what the next apply deletes: the prior state's unlisted items,
// less any the configuration now lists and any skip says another container
// is taking.
func strays(unlisted types.Map, planned map[string]bool, skip func(id string) bool) map[string]string {
	out := map[string]string{}
	if unlisted.IsNull() || unlisted.IsUnknown() {
		return out
	}
	for id, v := range unlisted.Elements() {
		if planned[id] || (skip != nil && skip(id)) {
			continue
		}
		s, _ := str(v)
		out[id] = s
	}
	return out
}

// planStrays marks every stray as about to be deleted, and fails the plan for
// any that is a rule or section of this configuration: deleting it would only
// make its resource create it again on the next apply. The check is shared
// with the resources (see registry.go), so it holds whichever plans first.
func planStrays(c *mockapi.Client, gone map[string]string, display string) diag.Diagnostics {
	var d diag.Diagnostics
	var deleting []string
	for _, id := range sortedKeys(gone) {
		if managedBy := regFor(c).markDoomed(id, display); managedBy != "" {
			d.AddError("Item defined but not listed",
				fmt.Sprintf("%s is in %s, which does not list it. It is not deleted because it is defined in this configuration. "+
					"List it in a container (%s or another one), or remove the resource.", managedBy, display, display))
			continue
		}
		deleting = append(deleting, fmt.Sprintf("%s (%s)", gone[id], id))
	}
	if len(deleting) > 0 && !d.HasError() {
		d.AddWarning("Apply deletes items this configuration does not list",
			fmt.Sprintf("%s holds items it does not list, for example made in the UI. Apply deletes them:\n  %s",
				display, strings.Join(deleting, "\n  ")))
	}
	return d
}

// checkClaims registers this container's known ids and fails the plan for any
// another container already lists.
func checkClaims(c *mockapi.Client, owner claimant, ids map[string]bool) diag.Diagnostics {
	var d diag.Diagnostics
	conflicts := regFor(c).claim(owner, ids)
	for _, id := range sortedKeys(conflicts) {
		d.AddError("Item listed by two containers",
			fmt.Sprintf("%s lists %s, which %s also lists. An item belongs to exactly one container: remove it from one of them.",
				owner.display, id, conflicts[id]))
	}
	return d
}
