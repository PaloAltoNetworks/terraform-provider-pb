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
// The configuration lists members as `{ id = <resource>, position = N }` in
// `items`. Terraform converts the resource to the item type, dropping every
// other attribute, so ids are never typed and the name is known at plan time
// even when the id is not.
//
// `items` is write-only: it is read from the configuration and never stored in
// the plan or the state, so it never appears in a plan. What the plan shows is
// `placements`, computed from it: a map keyed by the item's name. A map has a
// stable key per item, so changing one number plans as one line under that
// name (`~ "allow_admins" = { ~ position = 10 -> 50 }`). Every shape that
// lacks a key reads worse (measured, see docs/option-d.md): a set shows a
// changed element as one removal and one addition, and a list pairs elements
// by index, so a line that moves and changes rewrites every element in
// between.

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

// placementType is one value of `placements`. The reference is called `ref`,
// not `id`, so that the plan hides it while it is unchanged: Terraform prints
// an unchanged attribute named id, name or tags in full.
var placementType = types.ObjectType{AttrTypes: map[string]attr.Type{
	"position": types.Int64Type, "ref": itemType,
}}

func itemsAttr(desc string) schema.ListAttribute {
	return schema.ListAttribute{MarkdownDescription: desc, ElementType: entryType, WriteOnly: true}
}

func placementsAttr() schema.MapAttribute {
	return schema.MapAttribute{
		MarkdownDescription: "What `items` places, keyed by each item's name: its position and the item. Computed from " +
			"`items`, which is write-only, so that a plan shows one line per changed item.",
		ElementType: placementType,
		Computed:    true,
	}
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

func emptyPlacements() types.Map { return types.MapValueMust(placementType, map[string]attr.Value{}) }

// element is one entry of a container's `items`. Every part can be unknown at
// plan time; the id is, for an item created in the same apply.
type element struct {
	id, name, policy, kind string
	idOK, nameOK           bool
	policyOK, kindOK       bool
	pos                    int64
	posOK                  bool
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
	for _, v := range l.Elements() {
		var e element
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

// label names an element by its item's name, or by its position while the
// name is unknown: at validation time a reference is not evaluated yet.
func (e element) label() string {
	switch {
	case e.nameOK:
		return fmt.Sprintf("%q", e.name)
	case e.posOK:
		return fmt.Sprintf("the item at position %d", e.pos)
	}
	return "an item"
}

// knownIDs is every known id in a container's `items`.
func knownIDs(l types.List) map[string]bool {
	out := map[string]bool{}
	for _, e := range elements(l) {
		if e.idOK {
			out[e.id] = true
		}
	}
	return out
}

// placedIDs is every id a container's `placements` holds.
func placedIDs(m types.Map) map[string]bool {
	out := map[string]bool{}
	if m.IsNull() || m.IsUnknown() {
		return out
	}
	for _, v := range m.Elements() {
		o, ok := v.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		if ref, ok := o.Attributes()["ref"].(types.Object); ok && !ref.IsNull() && !ref.IsUnknown() {
			if id, ok := str(ref.Attributes()["id"]); ok {
				out[id] = true
			}
		}
	}
	return out
}

// placementsFromItems builds `placements` from the configured `items`. It is
// unknown while the list, or an element's name (its key), is.
func placementsFromItems(l types.List) types.Map {
	if l.IsNull() {
		return emptyPlacements()
	}
	if l.IsUnknown() {
		return types.MapUnknown(placementType)
	}
	out := map[string]attr.Value{}
	for _, v := range l.Elements() {
		o, ok := v.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			return types.MapUnknown(placementType)
		}
		ref, ok := o.Attributes()["id"].(types.Object)
		if !ok || ref.IsNull() || ref.IsUnknown() {
			return types.MapUnknown(placementType)
		}
		name, ok := str(ref.Attributes()["name"])
		if !ok {
			return types.MapUnknown(placementType)
		}
		out[name] = types.ObjectValueMust(placementType.AttrTypes, map[string]attr.Value{
			"position": o.Attributes()["position"], "ref": ref,
		})
	}
	return types.MapValueMust(placementType, out)
}

func placementValue(id, name, policy, kind string, pos int64) attr.Value {
	ref := types.ObjectValueMust(itemType.AttrTypes, map[string]attr.Value{
		"id": types.StringValue(id), "name": types.StringValue(name), "policy": types.StringValue(policy), "type": types.StringValue(kind),
	})
	return types.ObjectValueMust(placementType.AttrTypes, map[string]attr.Value{"position": types.Int64Value(pos), "ref": ref})
}

// validate checks one container's `items` on its own: at plan time every value
// is known, so nothing here waits for apply. kinds is what the container may
// hold.
func validate(l types.List, policy types.String, kinds ...string) diag.Diagnostics {
	var d diag.Diagnostics
	if l.IsUnknown() || l.IsNull() {
		return d
	}
	els := elements(l)
	byID, byName, byPos := map[string]int{}, map[string]int{}, map[int64]int{}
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
		twice := false
		if e.idOK {
			if j, dup := byID[e.id]; dup {
				d.AddAttributeError(p, "Item listed twice", fmt.Sprintf("%s and %s are the same item.", els[j].label(), e.label()))
				twice = true
			}
			byID[e.id] = i
		}
		// The name is the key of `placements`, so it is unique within a
		// container. A new item has no id yet; the same name twice is most
		// likely the same new item written twice.
		if e.nameOK {
			if j, dup := byName[e.name]; dup && !twice {
				d.AddAttributeError(p, "Name used twice",
					fmt.Sprintf("%s and %s are both named %q: either one item is listed twice (remove one line), or two items share "+
						"a name. Names must be unique within a container, since they are the keys of placements.",
						els[j].label(), e.label(), e.name))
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
			who := "Two items"
			if els[j].nameOK && e.nameOK {
				who = els[j].label() + " and " + e.label()
			}
			d.AddAttributeError(p.AtName("position"), "Position used twice",
				fmt.Sprintf("%s both have position %d. Positions must be unique within a container.", who, e.pos))
			continue
		}
		byPos[e.pos] = i
	}
	return d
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

// fromLive rebuilds a container's `placements` from the live members. Each
// item the prior state places takes its live name and position. An item that is
// no longer in the container is dropped, so the plan shows it being put back.
// A live member the prior state does not place is unlisted. A null prior means
// import: every live member is placed.
func fromLive(p mockapi.Policy, sectionID, policy string, prior types.Map) (placements types.Map, unlisted types.Map) {
	live := containerOf(p, sectionID)
	placed := placedIDs(prior)
	vals := map[string]attr.Value{}
	listed := map[string]bool{}
	for _, m := range live {
		if !prior.IsNull() && !prior.IsUnknown() && !placed[m.id] {
			continue
		}
		key := m.name
		if _, taken := vals[key]; taken {
			key = m.name + "#" + m.id
		}
		vals[key] = placementValue(m.id, m.name, policy, m.kind, m.pos)
		listed[m.id] = true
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
	return types.MapValueMust(placementType, vals), types.MapValueMust(types.StringType, u)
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
