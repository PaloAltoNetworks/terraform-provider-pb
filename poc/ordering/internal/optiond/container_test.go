// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	noRule    = types.ObjectNull(ruleConfigType.AttrTypes)
	noSection = types.ObjectNull(sectionConfigType.AttrTypes)
)

// rule is a rule as the configuration writes it (an object of ruleConfigType).
func rule(name, action string, pos int64) types.Object {
	return types.ObjectValueMust(ruleConfigType.AttrTypes, map[string]attr.Value{
		"name": types.StringValue(name), "description": types.StringNull(), "action": types.StringValue(action),
		"enabled": types.BoolNull(), "position": types.Int64Value(pos),
	})
}

// ruleWith sets some of a rule's parts.
func ruleWith(name string, pos types.Int64, nameV types.String) types.Object {
	_ = name
	return types.ObjectValueMust(ruleConfigType.AttrTypes, map[string]attr.Value{
		"name": nameV, "description": types.StringNull(), "action": types.StringValue("allow"),
		"enabled": types.BoolNull(), "position": pos,
	})
}

// item is one item of the policy: a rule or a section, the other one null.
func item(r, s types.Object) attr.Value {
	return types.ObjectValueMust(policyItemType.AttrTypes, map[string]attr.Value{"rule": r, "section": s})
}

func ruleItem(name, action string, pos int64) attr.Value {
	return item(rule(name, action, pos), noSection)
}

func ruleList(rules ...types.Object) types.List {
	vals := make([]attr.Value, len(rules))
	for i, r := range rules {
		vals[i] = r
	}
	return types.ListValueMust(ruleConfigType, vals)
}

// sectionItem is a section with its rules.
func sectionItem(name string, pos int64, rules ...types.Object) attr.Value {
	s := types.ObjectValueMust(sectionConfigType.AttrTypes, map[string]attr.Value{
		"name": types.StringValue(name), "description": types.StringNull(), "position": types.Int64Value(pos),
		"rules": ruleList(rules...),
	})
	return item(noRule, s)
}

func items(vals ...attr.Value) types.List { return types.ListValueMust(policyItemType, vals) }

func summaries(ds []diag.Diagnostic) string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Summary()+": "+d.Detail())
	}
	return strings.Join(out, "\n")
}

func checkDiags(t *testing.T, d diag.Diagnostics, wantErr string) {
	t.Helper()
	errs := summaries(d.Errors())
	if wantErr == "" && errs != "" {
		t.Errorf("unexpected error: %s", errs)
	}
	if wantErr != "" && !strings.Contains(errs, wantErr) {
		t.Errorf("want error containing %q, got %q", wantErr, errs)
	}
	if w := summaries(d.Warnings()); w != "" {
		t.Errorf("unexpected warning: %s", w)
	}
}

func TestValidateItems(t *testing.T) {
	both := item(rule("x", "allow", 10), types.ObjectValueMust(sectionConfigType.AttrTypes, map[string]attr.Value{
		"name": types.StringValue("s"), "description": types.StringNull(), "position": types.Int64Value(20), "rules": ruleList(),
	}))
	unknownName := item(ruleWith("a", types.Int64Value(20), types.StringUnknown()), noSection)

	cases := []struct {
		name    string
		items   types.List
		wantErr string
	}{
		{name: "in order", items: items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20))},
		{
			name:    "out of order",
			items:   items(ruleItem("a", "allow", 20), ruleItem("b", "allow", 10)),
			wantErr: "Items out of order: \"b\" (position 10) is written after \"a\" (position 20)",
		},
		{
			name:    "out of order, the expected order is printed",
			items:   items(ruleItem("c", "allow", 30), ruleItem("a", "allow", 10), ruleItem("b", "allow", 20)),
			wantErr: "10 \"a\"\n  20 \"b\"\n  30 \"c\"",
		},
		{
			name:    "a section is compared with the rules around it",
			items:   items(sectionItem("s", 30), ruleItem("a", "allow", 10)),
			wantErr: "Items out of order",
		},
		// A name that is not known yet cannot be compared: Terraform validates first
		// with values not yet evaluated, and the check runs again in the plan.
		{name: "an unknown name is not compared", items: items(ruleItem("a", "allow", 30), unknownName, ruleItem("c", "allow", 40))},
		{
			name:    "a known pair around an unknown one is still checked",
			items:   items(ruleItem("a", "allow", 30), unknownName, ruleItem("c", "allow", 10)),
			wantErr: "Items out of order",
		},
		{
			name:    "an unknown position is skipped, the pair around it is checked",
			items:   items(ruleItem("a", "allow", 30), item(ruleWith("b", types.Int64Unknown(), types.StringValue("b")), noSection), ruleItem("c", "allow", 10)),
			wantErr: "Items out of order",
		},
		{name: "position used twice", items: items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 10)), wantErr: "Position used twice"},
		{name: "position below one", items: items(ruleItem("a", "allow", 0)), wantErr: `"a" has position 0; positions start at 1`},
		{
			name:    "one name for two rules",
			items:   items(ruleItem("a", "allow", 10), ruleItem("a", "block", 20)),
			wantErr: `Names must be unique within a container`,
		},
		{
			name:    "one name for a rule and a section",
			items:   items(ruleItem("a", "allow", 10), sectionItem("a", 20)),
			wantErr: `both named "a"`,
		},
		{name: "a section with rules", items: items(sectionItem("s", 10, rule("a", "allow", 10), rule("b", "allow", 20)))},
		{
			name:    "a section's rules are checked",
			items:   items(sectionItem("s", 10, rule("a", "allow", 20), rule("b", "allow", 10))),
			wantErr: "Items out of order",
		},
		{
			name:    "a name used twice inside a section",
			items:   items(sectionItem("s", 10, rule("a", "allow", 10), rule("a", "block", 20))),
			wantErr: `Names must be unique within a container`,
		},
		{
			name:    "a position used twice inside a section",
			items:   items(sectionItem("s", 10, rule("a", "allow", 10), rule("b", "block", 10))),
			wantErr: `Position used twice`,
		},
		{name: "the same name in two sections is fine", items: items(
			sectionItem("s", 10, rule("a", "allow", 10)), sectionItem("t", 20, rule("a", "allow", 10)))},
		{name: "an item that holds a rule and a section", items: items(both), wantErr: "Item must hold exactly one thing"},
		{name: "an item that holds nothing", items: items(item(noRule, noSection)), wantErr: "Item must hold exactly one thing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkDiags(t, validateItems(tc.items), tc.wantErr) })
	}
}

func TestValidateRules(t *testing.T) {
	cases := []struct {
		name    string
		rules   types.List
		wantErr string
	}{
		{name: "in order", rules: ruleList(rule("a", "allow", 10), rule("b", "allow", 20))},
		{name: "out of order", rules: ruleList(rule("a", "allow", 20), rule("b", "allow", 10)), wantErr: "Items out of order"},
		{name: "position used twice", rules: ruleList(rule("a", "allow", 10), rule("b", "allow", 10)), wantErr: "Position used twice"},
		{name: "name used twice", rules: ruleList(rule("a", "allow", 10), rule("a", "allow", 20)), wantErr: "Name used twice"},
		{name: "none", rules: types.ListNull(ruleConfigType)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkDiags(t, validateRules(tc.rules), tc.wantErr) })
	}
}

// nodesOf resolves elements the way ModifyPlan does, against a prior state.
func nodesOf(items types.List, prior types.Map) ([]node, bool) {
	return buildNodes(elements(items), "", indexPlacements(prior).carry)
}

func placementAt(t *testing.T, m types.Map, name string) types.Object {
	t.Helper()
	o, ok := m.Elements()[name].(types.Object)
	if !ok {
		t.Fatalf("no placement %q in %v", name, m)
	}
	return o
}

func TestPlacements(t *testing.T) {
	prior := types.MapNull(placementType)

	t.Run("keyed by name, whatever order the items are written in", func(t *testing.T) {
		m := placementsOf(nodesOf(items(ruleItem("b", "allow", 20), ruleItem("a", "allow", 10)), prior))
		if len(m.Elements()) != 2 || placementAt(t, m, "a").Attributes()["position"].(types.Int64).ValueInt64() != 10 {
			t.Errorf("got %v", m)
		}
	})

	t.Run("a new rule has its content and an unknown id", func(t *testing.T) {
		p := placementAt(t, placementsOf(nodesOf(items(ruleItem("a", "allow", 10)), prior)), "a")
		a := p.Attributes()
		if !a["item_id"].(types.String).IsUnknown() {
			t.Errorf("a new item's id should be unknown, got %v", p)
		}
		if act, _ := str(a["action"]); act != "allow" || !a["enabled"].(types.Bool).ValueBool() {
			t.Errorf("content: got %v (enabled defaults to true)", p)
		}
		if kind, _ := str(a["kind"]); kind != kindRule || !a["rules"].IsNull() {
			t.Errorf("a rule has no rules of its own: %v", p)
		}
	})

	t.Run("a section nests its rules by name", func(t *testing.T) {
		m := placementsOf(nodesOf(items(sectionItem("s", 10, rule("a", "allow", 10), rule("b", "block", 20))), prior))
		sec := placementAt(t, m, "s").Attributes()
		if kind, _ := str(sec["kind"]); kind != kindSection || !sec["action"].IsNull() {
			t.Errorf("section: %v", sec)
		}
		rules := sec["rules"].(types.Map)
		if len(rules.Elements()) != 2 || rules.Elements()["a"] == nil || rules.Elements()["b"] == nil {
			t.Errorf("got %v", rules)
		}
	})

	t.Run("a name that is not evaluated yet leaves the map unknown", func(t *testing.T) {
		unknown := item(ruleWith("a", types.Int64Value(10), types.StringUnknown()), noSection)
		if m := placementsOf(nodesOf(items(unknown), prior)); !m.IsUnknown() {
			t.Errorf("got %v", m)
		}
	})

	t.Run("nothing listed is an empty map, not null", func(t *testing.T) {
		if m := placementsOf(nodesOf(items(), prior)); m.IsNull() || m.IsUnknown() || len(m.Elements()) != 0 {
			t.Errorf("got %v", m)
		}
	})
}

// A state as an apply leaves it: ids known. The tests build the next plan from it.
func appliedState(items types.List) types.Map {
	nodes, ok := nodesOf(items, types.MapNull(placementType))
	for i := range nodes {
		assignIDs(&nodes[i])
	}
	return placementsOf(nodes, ok)
}

func assignIDs(n *node) {
	n.id = types.StringValue("0" + strings.ToUpper(n.kind[:1]) + "-" + n.name)
	for i := range n.children {
		assignIDs(&n.children[i])
	}
}

func TestCarryIDs(t *testing.T) {
	prior := appliedState(items(
		ruleItem("a", "allow", 10),
		sectionItem("s1", 20, rule("x", "allow", 10)),
		sectionItem("s2", 30, rule("y", "allow", 10)),
	))
	idOf := func(m types.Map, name string) string {
		id, _ := str(placementAt(t, m, name).Attributes()["item_id"])
		return id
	}
	ruleIDIn := func(m types.Map, section, name string) string {
		rules := placementAt(t, m, section).Attributes()["rules"].(types.Map)
		id, _ := str(rules.Elements()[name].(types.Object).Attributes()["item_id"])
		return id
	}

	t.Run("an item keeps its id when its content changes", func(t *testing.T) {
		m := placementsOf(nodesOf(items(ruleItem("a", "block", 50), sectionItem("s1", 20), sectionItem("s2", 30)), prior))
		if got := idOf(m, "a"); got != "0R-a" {
			t.Errorf("id: got %q", got)
		}
		if got := idOf(m, "s1"); got != "0S-s1" {
			t.Errorf("a section keeps its id too: got %q", got)
		}
	})

	t.Run("a renamed item is a new item", func(t *testing.T) {
		p := placementAt(t, placementsOf(nodesOf(items(ruleItem("a2", "allow", 10)), prior)), "a2")
		if !p.Attributes()["item_id"].(types.String).IsUnknown() {
			t.Errorf("a renamed item's id should be unknown, got %v", p)
		}
	})

	t.Run("a rule moved between sections keeps its id", func(t *testing.T) {
		m := placementsOf(nodesOf(items(
			sectionItem("s1", 20),
			sectionItem("s2", 30, rule("y", "allow", 10), rule("x", "allow", 20)),
		), prior))
		if got := ruleIDIn(m, "s2", "x"); got != "0R-x" {
			t.Errorf("x moved from s1 to s2 and should keep its id, got %q", got)
		}
	})

	t.Run("a rule moved from a section to the top level keeps its id", func(t *testing.T) {
		m := placementsOf(nodesOf(items(ruleItem("x", "allow", 5), sectionItem("s1", 20), sectionItem("s2", 30)), prior))
		if got := idOf(m, "x"); got != "0R-x" {
			t.Errorf("id: got %q", got)
		}
	})

	t.Run("a rule moved into a section that is new keeps its id", func(t *testing.T) {
		m := placementsOf(nodesOf(items(sectionItem("fresh", 20, rule("x", "allow", 10)), sectionItem("s1", 30), sectionItem("s2", 40)), prior))
		if got := ruleIDIn(m, "fresh", "x"); got != "0R-x" {
			t.Errorf("id: got %q", got)
		}
		if !placementAt(t, m, "fresh").Attributes()["item_id"].(types.String).IsUnknown() {
			t.Errorf("the new section has no id yet")
		}
	})

	t.Run("a section that has the same name as a rule is not that rule", func(t *testing.T) {
		p := placementAt(t, placementsOf(nodesOf(items(sectionItem("a", 10)), prior)), "a")
		if !p.Attributes()["item_id"].(types.String).IsUnknown() {
			t.Errorf("a section is not a rule of the same name: %v", p)
		}
	})
}

func TestIndexPlacements(t *testing.T) {
	ix := indexPlacements(appliedState(items(
		ruleItem("a", "block", 10),
		sectionItem("s", 20, rule("x", "allow", 10)),
	)))
	if it := ix.byID["0R-a"]; it.action != "block" || it.container != "" || it.kind != kindRule {
		t.Errorf("top-level rule: %+v", it)
	}
	if it := ix.byID["0R-x"]; it.container != "s" || it.kind != kindRule {
		t.Errorf("a rule inside a section belongs to that container: %+v", it)
	}
	if it := ix.byID["0S-s"]; it.kind != kindSection {
		t.Errorf("section: %+v", it)
	}
	if !ix.placed["0R-x"] || !ix.placed["0S-s"] || !ix.placed["0R-a"] {
		t.Errorf("placed: %v", ix.placed)
	}
	if got := indexPlacements(types.MapNull(placementType)); len(got.placed) != 0 {
		t.Error("a null map places nothing")
	}

	nodes, ok := nodesOf(items(ruleItem("n", "allow", 10)), types.MapNull(placementType))
	if m := placementsOf(nodes, ok); len(indexPlacements(m).placed) != 0 {
		t.Errorf("unknown ids are not placed: %v", indexPlacements(m).placed)
	}
}
