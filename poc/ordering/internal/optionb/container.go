// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionb

import (
	"context"
	"fmt"
	"regexp"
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
// The configuration names members by label: `members` maps a label to an id
// and `order` lists the labels. Labels are known at plan time even when the
// ids are not, so plans read by name.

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

// fromLive rebuilds the container's attributes from the live members.
// Members keep the label the prior state gave their id; a live member with no
// label is unlisted: made outside Terraform, or moved here by something else.
// A labelled id no longer in the container is dropped, so the plan shows it
// being put back.
func fromLive(live []member, priorLabels map[string]string) (members types.Map, order types.List, unlisted types.Map) {
	m := map[string]attr.Value{}
	var o []attr.Value
	u := map[string]attr.Value{}
	for _, x := range live {
		if label, ok := priorLabels[x.id]; ok {
			m[label] = types.StringValue(x.id)
			o = append(o, types.StringValue(label))
			continue
		}
		u[x.id] = types.StringValue(x.name)
	}
	return types.MapValueMust(types.StringType, m), listOf(o), types.MapValueMust(types.StringType, u)
}

// importLabels gives every live member a label derived from its name, for
// import, where there is no prior state to take labels from.
func importLabels(live []member) map[string]string {
	out := map[string]string{}
	used := map[string]bool{}
	for _, x := range live {
		base := slug(x.name)
		label := base
		for n := 2; used[label]; n++ {
			label = fmt.Sprintf("%s_%d", base, n)
		}
		used[label] = true
		out[x.id] = label
	}
	return out
}

var nonWord = regexp.MustCompile(`[^a-z0-9]+`)

func slug(name string) string {
	s := strings.Trim(nonWord.ReplaceAllString(strings.ToLower(name), "_"), "_")
	if s == "" {
		return "item"
	}
	return s
}

func listOf(vals []attr.Value) types.List {
	if vals == nil {
		vals = []attr.Value{}
	}
	return types.ListValueMust(types.StringType, vals)
}

// labelsByID inverts a members map, skipping unknown ids.
func labelsByID(members types.Map) map[string]string {
	out := map[string]string{}
	for label, v := range members.Elements() {
		s, ok := v.(types.String)
		if ok && !s.IsUnknown() && !s.IsNull() {
			out[s.ValueString()] = label
		}
	}
	return out
}

// wanted is the planned member ids in order. ok is false while any is unknown.
func wanted(members types.Map, order types.List) (ids []string, ok bool) {
	el := members.Elements()
	ok = true
	for _, v := range order.Elements() {
		label := v.(types.String).ValueString()
		s, found := el[label].(types.String)
		if !found || s.IsUnknown() || s.IsNull() {
			ok = false
			continue
		}
		ids = append(ids, s.ValueString())
	}
	return ids, ok
}

// validate checks that order lists every label of members exactly once, and
// that no known id is listed twice.
func validate(members types.Map, order types.List, membersAttr, orderAttr string) diag.Diagnostics {
	var d diag.Diagnostics
	if members.IsUnknown() || order.IsUnknown() || members.IsNull() || order.IsNull() {
		return d
	}
	keys := members.Elements()
	seen := map[string]bool{}
	for i, v := range order.Elements() {
		s := v.(types.String)
		if s.IsUnknown() {
			continue
		}
		label := s.ValueString()
		p := path.Root(orderAttr).AtListIndex(i)
		if seen[label] {
			d.AddAttributeError(p, "Label listed twice", fmt.Sprintf("%q appears more than once in %s.", label, orderAttr))
		}
		seen[label] = true
		if _, ok := keys[label]; !ok {
			d.AddAttributeError(p, "Unknown label",
				fmt.Sprintf("%q is in %s but not in %s. Every label in %s must be a key of %s.", label, orderAttr, membersAttr, orderAttr, membersAttr))
		}
	}
	ids := map[string]string{}
	for _, label := range sortedLabels(keys) {
		if !seen[label] {
			d.AddAttributeError(path.Root(membersAttr).AtMapKey(label), "Label missing from order",
				fmt.Sprintf("%q is in %s but not in %s, so it has no place in the order.", label, membersAttr, orderAttr))
		}
		s := keys[label].(types.String)
		if s.IsUnknown() || s.IsNull() {
			continue
		}
		if other, dup := ids[s.ValueString()]; dup {
			d.AddAttributeError(path.Root(membersAttr).AtMapKey(label), "Same item listed twice",
				fmt.Sprintf("%q and %q point at the same id %s.", other, label, s.ValueString()))
		}
		ids[s.ValueString()] = label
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

func stringList(ctx context.Context, l types.List) []string {
	var out []string
	_ = l.ElementsAs(ctx, &out, false)
	return out
}
