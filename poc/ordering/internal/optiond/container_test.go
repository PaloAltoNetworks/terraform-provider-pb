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

func list(vals ...attr.Value) types.List { return types.ListValueMust(entryType, vals) }

// entry is one element of `items` as the configuration writes it.
func entry(id, name, policy, kind string, pos int64) attr.Value {
	ref := types.ObjectValueMust(itemType.AttrTypes, map[string]attr.Value{
		"id": types.StringValue(id), "name": types.StringValue(name), "policy": types.StringValue(policy), "type": types.StringValue(kind),
	})
	return types.ObjectValueMust(entryType.AttrTypes, map[string]attr.Value{"id": ref, "position": types.Int64Value(pos)})
}

func rule(name string, pos int64) attr.Value { return entry("0RL"+name, name, "web", kindRule, pos) }

// newRule is an element whose item is created in the same apply: its id is
// unknown, its name is not.
func newRule(name string, pos int64) attr.Value {
	ref := types.ObjectValueMust(itemType.AttrTypes, map[string]attr.Value{
		"id": types.StringUnknown(), "name": types.StringValue(name), "policy": types.StringValue("web"), "type": types.StringValue(kindRule),
	})
	return types.ObjectValueMust(entryType.AttrTypes, map[string]attr.Value{"id": ref, "position": types.Int64Value(pos)})
}

// unknownItem is an element as validation first sees it: the referenced
// resource is not evaluated yet, only the position literal is known.
func unknownItem(pos int64) attr.Value {
	return types.ObjectValueMust(entryType.AttrTypes, map[string]attr.Value{
		"id": types.ObjectUnknown(itemType.AttrTypes), "position": types.Int64Value(pos),
	})
}

func summaries(ds []diag.Diagnostic) string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Summary()+": "+d.Detail())
	}
	return strings.Join(out, "\n")
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name    string
		items   types.List
		kinds   []string
		wantErr string
	}{
		{name: "in order", items: list(rule("a", 10), rule("b", 20))},
		// The positions set the order, so the order written has no meaning.
		{name: "any order", items: list(rule("a", 20), rule("b", 10))},
		{name: "position used twice", items: list(rule("a", 10), rule("b", 10)), wantErr: "Position used twice"},
		{
			name:    "position used twice before references are known",
			items:   list(unknownItem(10), unknownItem(10), rule("b", 20)),
			wantErr: "Two items both have position 10",
		},
		{name: "position below one", items: list(rule("a", 0)), wantErr: `"a" has position 0; positions start at 1`},
		{name: "item listed twice", items: list(rule("a", 10), rule("a", 20)), wantErr: `"a" and "a" are the same item`},
		{
			name:    "one name for two items",
			items:   list(entry("0RL1", "a", "web", kindRule, 10), entry("0RL2", "a", "web", kindRule, 20)),
			wantErr: `Names must be unique within a container`,
		},
		{
			name:    "one name for two new items",
			items:   list(newRule("a", 10), newRule("a", 20)),
			wantErr: `both named "a"`,
		},
		{
			name:    "section in a section",
			items:   list(entry("0SRs", "s", "web", kindSection, 10)),
			kinds:   []string{kindRule},
			wantErr: `"s" is a section, but this container holds only rules`,
		},
		{
			name:    "item of another policy",
			items:   list(entry("0RLx", "x", "other", kindRule, 10)),
			wantErr: `belongs to policy "other", not "web"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kinds := tc.kinds
			if kinds == nil {
				kinds = []string{kindRule, kindSection}
			}
			d := validate(tc.items, types.StringValue("web"), kinds...)
			errs := summaries(d.Errors())
			if tc.wantErr == "" && errs != "" {
				t.Errorf("unexpected error: %s", errs)
			}
			if tc.wantErr != "" && !strings.Contains(errs, tc.wantErr) {
				t.Errorf("want error containing %q, got %q", tc.wantErr, errs)
			}
			if w := summaries(d.Warnings()); w != "" {
				t.Errorf("unexpected warning: %s", w)
			}
		})
	}
}

func TestPlacementsFromItems(t *testing.T) {
	pos := func(m types.Map, name string) int64 {
		t.Helper()
		o, ok := m.Elements()[name].(types.Object)
		if !ok {
			t.Fatalf("no placement %q in %v", name, m)
		}
		return o.Attributes()["position"].(types.Int64).ValueInt64()
	}

	// Keyed by name, whatever order the items are written in.
	m := placementsFromItems(list(rule("b", 20), rule("a", 10)))
	if len(m.Elements()) != 2 || pos(m, "a") != 10 || pos(m, "b") != 20 {
		t.Errorf("got %v", m)
	}

	// A new item has a key (its name) even though its id is unknown.
	m = placementsFromItems(list(rule("a", 10), newRule("n", 15)))
	if pos(m, "n") != 15 {
		t.Errorf("got %v", m)
	}
	ref := m.Elements()["n"].(types.Object).Attributes()["ref"].(types.Object)
	if !ref.Attributes()["id"].(types.String).IsUnknown() {
		t.Errorf("a new item's id should be unknown in placements, got %v", ref)
	}

	// Nothing listed is an empty map, not null: the section has no rules.
	if m := placementsFromItems(types.ListNull(entryType)); m.IsNull() || m.IsUnknown() || len(m.Elements()) != 0 {
		t.Errorf("null items: got %v", m)
	}
	// An element that is not evaluated yet leaves the map unknown.
	if m := placementsFromItems(list(unknownItem(10))); !m.IsUnknown() {
		t.Errorf("unknown element: got %v", m)
	}
	if m := placementsFromItems(types.ListUnknown(entryType)); !m.IsUnknown() {
		t.Errorf("unknown list: got %v", m)
	}
}

func TestPlacedIDs(t *testing.T) {
	m := placementsFromItems(list(rule("a", 10), newRule("n", 15)))
	got := placedIDs(m)
	if len(got) != 1 || !got["0RLa"] {
		t.Errorf("only known ids count: got %v", got)
	}
	if len(placedIDs(types.MapNull(placementType))) != 0 {
		t.Error("a null map places nothing")
	}
}
