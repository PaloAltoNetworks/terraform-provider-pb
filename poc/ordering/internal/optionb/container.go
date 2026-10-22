// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionb

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// A container is one ordered list of the policy: a section's rules, or the
// top level (top-level rules and sections). orderpoc_section_b and
// orderpoc_policy_order_b each own one, and share everything in this file.
//
// The configuration lists members as a list of {id, name} objects, usually by
// passing whole resources (`rules = [orderpoc_rule_b.github, ...]`): Terraform
// drops every other attribute when converting to the element type. The name
// is known at plan time even when the id is not, so plans read by name.

// elemType is the element of a container list.
var elemType = types.ObjectType{AttrTypes: map[string]attr.Type{"id": types.StringType, "name": types.StringType}}

func elemValue(id, name string) attr.Value {
	return types.ObjectValueMust(elemType.AttrTypes, map[string]attr.Value{"id": types.StringValue(id), "name": types.StringValue(name)})
}

// member is one live item of a container, in evaluation order.
type member struct{ id, name string }

// containerOf lists the live members of one container: "" is the top level.
func containerOf(p mockapi.Policy, sectionID string) []member {
	var out []member
	for _, it := range p.Items {
		if sectionID == "" {
			out = append(out, member{it.ID(), it.Name()})
			continue
		}
		if it.Section != nil && it.Section.ID == sectionID {
			for _, r := range it.Section.Rules {
				out = append(out, member{r.ID, r.Name})
			}
		}
	}
	return out
}

// locations maps every live item to the section holding it, "" for top level.
func locations(p mockapi.Policy) map[string]string {
	out := map[string]string{}
	for _, it := range p.Items {
		out[it.ID()] = ""
		if it.Section != nil {
			for _, r := range it.Section.Rules {
				out[r.ID] = it.Section.ID
			}
		}
	}
	return out
}

// fromLive rebuilds the container's attributes from the live members, in live
// order. A member whose id the prior state listed stays listed, with its live
// name; one the prior state did not list is unlisted: made outside
// Terraform, or moved here by something else. A listed id no longer in the
// container is dropped, so the plan shows it being put back. known nil means
// import: every live member is listed.
func fromLive(live []member, known map[string]bool) (members types.List, unlisted types.Map) {
	var m []attr.Value
	u := map[string]attr.Value{}
	for _, x := range live {
		if known == nil || known[x.id] {
			m = append(m, elemValue(x.id, x.name))
			continue
		}
		u[x.id] = types.StringValue(x.name)
	}
	if m == nil {
		m = []attr.Value{}
	}
	return types.ListValueMust(elemType, m), types.MapValueMust(types.StringType, u)
}

// element is one entry of a container list, as written. Either part can be
// unknown at plan time; the id is, for a rule created in the same apply.
type element struct {
	id, name     string
	idOK, nameOK bool
}

func elements(l types.List) []element {
	var out []element
	for _, v := range l.Elements() {
		o, ok := v.(types.Object)
		if !ok || o.IsNull() || o.IsUnknown() {
			out = append(out, element{})
			continue
		}
		var e element
		if s, ok := o.Attributes()["id"].(types.String); ok && !s.IsUnknown() && !s.IsNull() {
			e.id, e.idOK = s.ValueString(), true
		}
		if s, ok := o.Attributes()["name"].(types.String); ok && !s.IsUnknown() && !s.IsNull() {
			e.name, e.nameOK = s.ValueString(), true
		}
		out = append(out, e)
	}
	return out
}

// knownIDs is every known id in a container list, for matching live members.
func knownIDs(l types.List) map[string]bool {
	out := map[string]bool{}
	for _, e := range elements(l) {
		if e.idOK {
			out[e.id] = true
		}
	}
	return out
}

// wanted is the planned member ids in order. ok is false while any is unknown.
func wanted(l types.List) (ids []string, ok bool) {
	ok = true
	for _, e := range elements(l) {
		if !e.idOK {
			ok = false
			continue
		}
		ids = append(ids, e.id)
	}
	return ids, ok
}

// validate rejects an item listed twice in one container. The schema already
// checks each element is an {id, name} object. Two elements with the same
// known id are the same item. Two with the same name are an error only while
// an id is unknown, since then they are most likely the same new rule written
// twice; with both ids known they are different items that share a name,
// which is allowed but makes the plan ambiguous, so it is a warning.
func validate(l types.List, attrName string) diag.Diagnostics {
	var d diag.Diagnostics
	if l.IsUnknown() || l.IsNull() {
		return d
	}
	byID := map[string]int{}
	byName := map[string]int{}
	for i, e := range elements(l) {
		p := path.Root(attrName).AtListIndex(i)
		if e.idOK {
			if j, dup := byID[e.id]; dup {
				d.AddAttributeError(p, "Item listed twice",
					fmt.Sprintf("Elements %d and %d of %s are the same item (%s).", j, i, attrName, e.id))
			}
			byID[e.id] = i
		}
		if !e.nameOK {
			continue
		}
		if j, dup := byName[e.name]; dup {
			prev := elements(l)[j]
			if e.idOK && prev.idOK {
				d.AddAttributeWarning(p, "Two items share a name",
					fmt.Sprintf("Elements %d and %d of %s are both named %q. They are different items, but the plan will not tell them apart.", j, i, attrName, e.name))
			} else {
				d.AddAttributeError(p, "Item listed twice",
					fmt.Sprintf("Elements %d and %d of %s are both %q.", j, i, attrName, e.name))
			}
		}
		byName[e.name] = i
	}
	return d
}

func sortedLabels[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// checkUnlisted fails the plan for every live member nobody declared. A
// container cannot delete a rule (its orderpoc_rule_b owns that), so the only
// honest answer to a rule it does not list is to stop and say so.
func checkUnlisted(unlisted types.Map, planned []string, where string) diag.Diagnostics {
	var d diag.Diagnostics
	if unlisted.IsNull() || unlisted.IsUnknown() {
		return d
	}
	listed := map[string]bool{}
	for _, id := range planned {
		listed[id] = true
	}
	var strays []string
	for _, id := range sortedLabels(unlisted.Elements()) {
		if !listed[id] {
			name := unlisted.Elements()[id].(types.String).ValueString()
			strays = append(strays, fmt.Sprintf("%q (%s)", name, id))
		}
	}
	if len(strays) > 0 {
		d.AddError(where+" has items this configuration does not list",
			"These are in "+where+" but not in its members:\n  "+strings.Join(strays, "\n  ")+
				"\nList them (import a rule into an orderpoc_rule_b first), or move or delete them in the UI.")
	}
	return d
}

// checkClaims registers this container's known ids and fails the plan for any
// another container already lists. See claims.go for what this cannot see.
func checkClaims(c *mockapi.Client, owner, display string, ids []string) diag.Diagnostics {
	var d diag.Diagnostics
	conflicts := claim(c, owner, display, ids)
	for _, id := range sortedLabels(conflicts) {
		d.AddError("Rule listed by two containers",
			fmt.Sprintf("%s lists %s, which %s also lists. A rule belongs to exactly one container: remove it from one of them.", display, id, conflicts[id]))
	}
	return d
}

// pullMoves puts want, in order, into the container (sectionID "" for the top
// level): the first at its top, each next one after the previous. Nothing is
// pushed out: a member no longer wanted stays until whoever now lists it
// pulls it, which keeps two containers changing in one apply from undoing
// each other's moves. Returns nil when the container already has want in
// order, ignoring other members.
func pullMoves(layout mockapi.Policy, sectionID string, want []string) []mockapi.Move {
	wantSet := map[string]bool{}
	for _, id := range want {
		wantSet[id] = true
	}
	var have []string
	for _, x := range containerOf(layout, sectionID) {
		if wantSet[x.id] {
			have = append(have, x.id)
		}
	}
	if strings.Join(have, ",") == strings.Join(want, ",") {
		return nil
	}
	moves := make([]mockapi.Move, 0, len(want))
	for i, id := range want {
		target := mockapi.Placement{Where: mockapi.Top, SectionID: sectionID}
		if i > 0 {
			target = mockapi.Placement{Where: mockapi.After, Anchor: want[i-1], SectionID: sectionID}
		}
		moves = append(moves, mockapi.Move{Subject: id, Target: target})
	}
	return moves
}

// verifyPlaced is the apply-time fallback for the claims check: after this
// container's moves, every member it lists must be in it, in order. A rule
// another container pulled away in the same apply fails here.
func verifyPlaced(layout mockapi.Policy, sectionID string, want []string, display string) error {
	where := locations(layout)
	for _, id := range want {
		if got, ok := where[id]; !ok {
			return fmt.Errorf("%s lists %s, which no longer exists", display, id)
		} else if got != sectionID {
			return fmt.Errorf("%s lists %s, but it ended up in section %s: is it listed by another container too?", display, id, got)
		}
	}
	return nil
}

// moveAll sends one atomic batch, retrying concurrent-write rejections.
func moveAll(c *mockapi.Client, policy string, moves []mockapi.Move) error {
	if len(moves) == 0 {
		return nil
	}
	if len(moves) > mockapi.MaxMoves {
		return fmt.Errorf("reordering needs %d moves but the API accepts at most %d in one atomic request", len(moves), mockapi.MaxMoves)
	}
	return retry(func() error { return c.Move(policy, moves) })
}
