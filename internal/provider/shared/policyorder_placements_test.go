// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared_test

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

var (
	contentType = types.ObjectType{AttrTypes: map[string]attr.Type{"action": types.StringType}}
	tt          = shared.NewPlacementTypes(contentType)
)

// nodesOf resolves elements the way ModifyPlan does, against a prior state, with each rule's content taken from the configuration.
func nodesOf(l types.List, prior types.Map) ([]shared.OrderNode, bool) {
	nodes, ok := shared.BuildOrderNodes(shared.ParseOrderItems(l), "", shared.IndexPlacements(prior).Carry)
	setContent(nodes)
	return nodes, ok
}

func setContent(nodes []shared.OrderNode) {
	for i := range nodes {
		if nodes[i].Kind == shared.OrderKindRule {
			action := nodes[i].Element.Object.Attributes()["action"]
			nodes[i].Content = types.ObjectValueMust(contentType.AttrTypes, map[string]attr.Value{"action": action})
		}
		setContent(nodes[i].Children)
	}
}

func placementsOfItems(l types.List, prior types.Map) types.Map {
	nodes, ok := nodesOf(l, prior)
	return tt.PlacementsOf(nodes, ok)
}

func placementAt(t *testing.T, m types.Map, name string) types.Object {
	t.Helper()
	o, ok := m.Elements()[name].(types.Object)
	if !ok {
		t.Fatalf("no placement %q in %v", name, m)
	}
	return o
}

func str(t *testing.T, v attr.Value) string {
	t.Helper()
	s, ok := v.(types.String)
	if !ok {
		t.Fatalf("not a string: %v", v)
	}
	return s.ValueString()
}

func TestPlacements(t *testing.T) {
	prior := types.MapNull(tt.Placement)

	t.Run("keyed by tf_name, whatever order the items are written in", func(t *testing.T) {
		m := placementsOfItems(items(ruleItem("b", "allow", 20), ruleItem("a", "allow", 10)), prior)
		pos, ok := placementAt(t, m, "a").Attributes()["position"].(types.Int64)
		if len(m.Elements()) != 2 || !ok || pos.ValueInt64() != 10 {
			t.Errorf("got %v", m)
		}
	})

	t.Run("a new rule has its content and an unknown id", func(t *testing.T) {
		a := placementAt(t, placementsOfItems(items(ruleItem("a", "allow", 10)), prior), "a").Attributes()
		if id, ok := a["item_id"].(types.String); !ok || !id.IsUnknown() {
			t.Errorf("a new item's id should be unknown, got %v", a["item_id"])
		}
		content, ok := a["content"].(types.Object)
		if !ok || str(t, content.Attributes()["action"]) != "allow" {
			t.Errorf("content: got %v", a["content"])
		}
		if str(t, a["kind"]) != shared.OrderKindRule || !a["rules"].IsNull() || !a["title"].IsNull() {
			t.Errorf("a rule has no title and no rules of its own: %v", a)
		}
	})

	t.Run("a section has its title and nests its rules by tf_name", func(t *testing.T) {
		m := placementsOfItems(items(sectionItem("s", 10, rule("a", "allow", 10), rule("b", "block", 20))), prior)
		sec := placementAt(t, m, "s").Attributes()
		if str(t, sec["kind"]) != shared.OrderKindSection || str(t, sec["title"]) != "Title of s" || !sec["content"].IsNull() {
			t.Errorf("section: %v", sec)
		}
		rules, ok := sec["rules"].(types.Map)
		if !ok || len(rules.Elements()) != 2 || rules.Elements()["a"] == nil || rules.Elements()["b"] == nil {
			t.Errorf("got %v", rules)
		}
	})

	t.Run("a name that is not evaluated yet leaves the map unknown", func(t *testing.T) {
		unknown := item(ruleWith(types.StringUnknown(), types.Int64Value(10), "allow"), noSection)
		if m := placementsOfItems(items(unknown), prior); !m.IsUnknown() {
			t.Errorf("got %v", m)
		}
	})

	t.Run("nothing listed is an empty map, not null", func(t *testing.T) {
		if m := placementsOfItems(items(), prior); m.IsNull() || m.IsUnknown() || len(m.Elements()) != 0 {
			t.Errorf("got %v", m)
		}
	})
}

// appliedState is a state as an apply leaves it, with ids known.
func appliedState(l types.List) types.Map {
	nodes, ok := nodesOf(l, types.MapNull(tt.Placement))
	for i := range nodes {
		assignIDs(&nodes[i])
	}
	return tt.PlacementsOf(nodes, ok)
}

func assignIDs(n *shared.OrderNode) {
	n.ID = types.StringValue("0" + strings.ToUpper(n.Kind[:1]) + "-" + n.Name)
	for i := range n.Children {
		assignIDs(&n.Children[i])
	}
}

func TestCarryIDs(t *testing.T) {
	prior := appliedState(items(
		ruleItem("a", "allow", 10),
		sectionItem("s1", 20, rule("x", "allow", 10)),
		sectionItem("s2", 30, rule("y", "allow", 10)),
	))
	idOf := func(m types.Map, name string) types.String {
		id, _ := placementAt(t, m, name).Attributes()["item_id"].(types.String)
		return id
	}
	ruleIDIn := func(m types.Map, sectionName, name string) types.String {
		rules, _ := placementAt(t, m, sectionName).Attributes()["rules"].(types.Map)
		entry, _ := rules.Elements()[name].(types.Object)
		id, _ := entry.Attributes()["item_id"].(types.String)
		return id
	}

	t.Run("an item keeps its id when its content changes", func(t *testing.T) {
		m := placementsOfItems(items(ruleItem("a", "block", 50), sectionItem("s1", 20), sectionItem("s2", 30)), prior)
		if got := idOf(m, "a").ValueString(); got != "0R-a" {
			t.Errorf("id: got %q", got)
		}
		if got := idOf(m, "s1").ValueString(); got != "0S-s1" {
			t.Errorf("a section keeps its id too: got %q", got)
		}
	})

	t.Run("a renamed item is a new item", func(t *testing.T) {
		m := placementsOfItems(items(ruleItem("a2", "allow", 10)), prior)
		if !idOf(m, "a2").IsUnknown() {
			t.Errorf("a renamed item's id should be unknown")
		}
	})

	t.Run("a rule moved between sections keeps its id", func(t *testing.T) {
		m := placementsOfItems(items(sectionItem("s1", 20), sectionItem("s2", 30, rule("y", "allow", 10), rule("x", "allow", 20))), prior)
		if got := ruleIDIn(m, "s2", "x").ValueString(); got != "0R-x" {
			t.Errorf("x moved from s1 to s2 and should keep its id, got %q", got)
		}
	})

	t.Run("a rule moved from a section to the top level keeps its id", func(t *testing.T) {
		m := placementsOfItems(items(ruleItem("x", "allow", 5), sectionItem("s1", 20), sectionItem("s2", 30)), prior)
		if got := idOf(m, "x").ValueString(); got != "0R-x" {
			t.Errorf("id: got %q", got)
		}
	})

	t.Run("a rule moved into a section that is new keeps its id", func(t *testing.T) {
		m := placementsOfItems(items(sectionItem("fresh", 20, rule("x", "allow", 10)), sectionItem("s1", 30), sectionItem("s2", 40)), prior)
		if got := ruleIDIn(m, "fresh", "x").ValueString(); got != "0R-x" {
			t.Errorf("id: got %q", got)
		}
		if !idOf(m, "fresh").IsUnknown() {
			t.Errorf("the new section has no id yet")
		}
	})

	t.Run("a section with the same name as a rule is not that rule", func(t *testing.T) {
		if m := placementsOfItems(items(sectionItem("a", 10)), prior); !idOf(m, "a").IsUnknown() {
			t.Errorf("a section is not a rule of the same name")
		}
	})

	t.Run("two rules of one name leave a moved rule without an id to carry", func(t *testing.T) {
		nodes, ok := nodesOf(items(sectionItem("s1", 10, rule("x", "allow", 10)), sectionItem("s2", 20, rule("x", "allow", 10))),
			types.MapNull(tt.Placement))
		nodes[0].ID, nodes[0].Children[0].ID = types.StringValue("0S-s1"), types.StringValue("0R-x1")
		nodes[1].ID, nodes[1].Children[0].ID = types.StringValue("0S-s2"), types.StringValue("0R-x2")
		both := tt.PlacementsOf(nodes, ok)
		m := placementsOfItems(items(ruleItem("x", "allow", 5)), both)
		if !idOf(m, "x").IsUnknown() {
			t.Errorf("which x moved is ambiguous, so the rule is new")
		}
	})
}

func TestIndexPlacements(t *testing.T) {
	ix := shared.IndexPlacements(appliedState(items(ruleItem("a", "block", 10), sectionItem("s", 20, rule("x", "allow", 10)))))
	if it := ix.ByID["0R-a"]; it.Container != "" || it.Kind != shared.OrderKindRule {
		t.Errorf("top-level rule: %+v", it)
	}
	if it := ix.ByID["0R-x"]; it.Container != "s" || it.Kind != shared.OrderKindRule {
		t.Errorf("a rule inside a section belongs to that container: %+v", it)
	}
	if it := ix.ByID["0S-s"]; it.Kind != shared.OrderKindSection || it.Title != "Title of s" {
		t.Errorf("section: %+v", it)
	}
	if !ix.Placed["0R-x"] || !ix.Placed["0S-s"] || !ix.Placed["0R-a"] {
		t.Errorf("placed: %v", ix.Placed)
	}
	if got := shared.IndexPlacements(types.MapNull(tt.Placement)); len(got.Placed) != 0 {
		t.Error("a null map places nothing")
	}
	nodes, ok := nodesOf(items(ruleItem("n", "allow", 10)), types.MapNull(tt.Placement))
	if m := tt.PlacementsOf(nodes, ok); len(shared.IndexPlacements(m).Placed) != 0 {
		t.Errorf("unknown ids are not placed")
	}
}

func TestOrderStrays(t *testing.T) {
	unlisted := types.MapValueMust(types.StringType, map[string]attr.Value{
		"r1": types.StringValue("rule one"), "r2": types.StringValue("rule two"),
	})
	got := shared.OrderStrays(unlisted, map[string]bool{"r2": true})
	if len(got) != 1 || got["r1"] != "rule one" {
		t.Errorf("an item the configuration now lists is not a stray: %v", got)
	}
	if got := shared.OrderStrays(types.MapNull(types.StringType), nil); len(got) != 0 {
		t.Errorf("got %v", got)
	}
	if d := shared.WarnStrays(map[string]string{"r1": "rule one"}, "the policy"); len(d.Warnings()) != 1 {
		t.Errorf("want one warning, got %v", d)
	}
	if d := shared.WarnStrays(nil, "the policy"); len(d) != 0 {
		t.Errorf("nothing to warn about, got %v", d)
	}
}
