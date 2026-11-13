// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

func row(id, typ string, pos int64, sectionID string) shared.Item {
	it := shared.Item{Id: id, Name: id, Type: typ, Position: &pos}
	if sectionID != "" {
		it.Section = &struct {
			Id   string `json:"id"`
			Name string `json:"name"`
		}{Id: sectionID}
	}
	return it
}

func TestBuildLiveTree(t *testing.T) {
	t.Run("rebuilds sections with their rules", func(t *testing.T) {
		tree, err := shared.BuildLiveTree([]shared.Item{
			row("a", "Rule", 0, ""), row("s", "Section", 1, ""), row("x", "Rule", 2, "s"), row("y", "Rule", 3, "s"), row("base", "Rule", 4, ""),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(tree.Items) != 3 || tree.Section("s") == nil || len(tree.Section("s").Rules) != 2 {
			t.Errorf("got %+v", tree)
		}
		if got := tree.TrailingRule(); got != "base" {
			t.Errorf("baseline: got %q", got)
		}
		want := []shared.OrderEntry{
			{Type: "Rule", ID: "a"}, {Type: "Section", ID: "s"}, {Type: "Rule", ID: "x", SectionID: "s"},
			{Type: "Rule", ID: "y", SectionID: "s"}, {Type: "Rule", ID: "base"},
		}
		for i, e := range tree.Entries() {
			if e != want[i] {
				t.Errorf("entry %d: got %+v, want %+v", i, e, want[i])
			}
		}
	})

	t.Run("positions may start anywhere as long as they are consecutive", func(t *testing.T) {
		if _, err := shared.BuildLiveTree([]shared.Item{row("a", "Rule", 1, ""), row("b", "Rule", 2, "")}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a policy with no top-level rule has no baseline", func(t *testing.T) {
		tree, err := shared.BuildLiveTree([]shared.Item{row("s", "Section", 0, "")})
		if err != nil || tree.TrailingRule() != "" {
			t.Fatalf("got %v %q", err, tree.TrailingRule())
		}
	})

	for name, tc := range map[string]struct {
		rows []shared.Item
		want string
	}{
		"a row listed twice":             {[]shared.Item{row("a", "Rule", 0, ""), row("a", "Rule", 1, "")}, "listed twice"},
		"a position that skips a row":    {[]shared.Item{row("a", "Rule", 0, ""), row("b", "Rule", 2, "")}, "has position 2"},
		"a rule away from its section":   {[]shared.Item{row("s", "Section", 0, ""), row("a", "Rule", 1, ""), row("x", "Rule", 2, "s")}, "away from its section"},
		"a rule of a section not listed": {[]shared.Item{row("x", "Rule", 0, "s")}, "away from its section"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := shared.BuildLiveTree(tc.rows)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

type flakyLister struct {
	shared.OrderAPI
	badReads int
	reads    int
}

func (l *flakyLister) ListRows(_ context.Context) ([]shared.Item, error) {
	l.reads++
	if l.reads <= l.badReads {
		return []shared.Item{row("a", "Rule", 0, ""), row("a", "Rule", 1, "")}, nil
	}
	return []shared.Item{row("a", "Rule", 0, "")}, nil
}

func TestReadLiveTreeStartsOverWhenThePagesContradictEachOther(t *testing.T) {
	l := &flakyLister{badReads: 2}
	tree, err := shared.ReadLiveTree(t.Context(), l)
	if err != nil || len(tree.Items) != 1 || l.reads != 3 {
		t.Fatalf("got %v, %+v after %d reads", err, tree, l.reads)
	}

	l = &flakyLister{badReads: 100}
	_, err = shared.ReadLiveTree(t.Context(), l)
	if !errors.Is(err, shared.ErrChangedWhileReading) || l.reads != 3 {
		t.Fatalf("got %v after %d reads", err, l.reads)
	}
}

func readFrom(f *fakePolicy) shared.ReadRuleFunc {
	return func(id string) (types.Object, error) {
		for _, r := range f.rows {
			if r.id == id {
				return types.ObjectValueMust(contentType.AttrTypes, map[string]attr.Value{"action": types.StringValue(r.action)}), nil
			}
		}
		return types.Object{}, errors.New("no such rule")
	}
}

func liveTreeOf(t *testing.T, f *fakePolicy) shared.LiveTree {
	t.Helper()
	tree, err := shared.ReadLiveTree(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func fromLive(t *testing.T, f *fakePolicy, prior types.Map) (types.Map, types.Map) {
	t.Helper()
	placements, unlisted, err := tt.FromLive(liveTreeOf(t, f), "", prior, readFrom(f))
	if err != nil {
		t.Fatal(err)
	}
	return placements, unlisted
}

func TestFromLiveGivesBackTheStateWhenNothingChanged(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), sectionItem("s", 20, rule("x", "block", 10)), ruleItem("b", "allow", 30)), none, nil)

	placements, unlisted := fromLive(t, f, state)
	if !placements.Equal(state) {
		t.Errorf("a refresh with no change must give the state back.\ngot  %v\nwant %v", placements, state)
	}
	if len(unlisted.Elements()) != 1 {
		t.Errorf("only the baseline is unlisted, got %v", unlisted)
	}
}

func TestFromLiveShowsContentChangedOutsideTerraform(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10)), none, nil)
	f.rows[0].action = "block"

	placements, _ := fromLive(t, f, state)
	content, _ := placementAt(t, placements, "a").Attributes()["content"].(types.Object)
	if str(t, content.Attributes()["action"]) != "block" {
		t.Errorf("got %v", content)
	}
	if pos, _ := placementAt(t, placements, "a").Attributes()["position"].(types.Int64); pos.ValueInt64() != 10 {
		t.Errorf("the position is the state's, the server knows none: %v", pos)
	}
}

func TestFromLiveShowsAnOrderChangedOutsideTerraform(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20), ruleItem("c", "allow", 30)), none, nil)
	f.rows[0], f.rows[1] = f.rows[1], f.rows[0]

	placements, _ := fromLive(t, f, state)
	pos := func(name string) int64 {
		p, _ := placementAt(t, placements, name).Attributes()["position"].(types.Int64)
		return p.ValueInt64()
	}
	if pos("b") >= pos("a") || pos("a") >= pos("c") {
		t.Errorf("positions must follow the live order: b=%d a=%d c=%d", pos("b"), pos("a"), pos("c"))
	}
}

func TestFromLiveListsWhatTheStateDoesNotPlaceAsUnlisted(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), sectionItem("s", 20)), none, nil)
	late := f.strangerRule("late")
	sec := sectionIDOf(f, "Title of s")
	at := slices.IndexFunc(f.rows, func(r fakeRow) bool { return r.id == sec })
	f.rows = slices.Insert(f.rows, at+1, fakeRow{id: "u-in", name: "inside", kind: "Rule", sectionID: sec, action: "allow"})

	_, unlisted := fromLive(t, f, state)
	if v, ok := unlisted.Elements()[late].(types.String); !ok || v.ValueString() != "rule late" {
		t.Errorf("got %v", unlisted)
	}
	if v, ok := unlisted.Elements()["u-in"].(types.String); !ok || !strings.Contains(v.ValueString(), "in section Title of s") {
		t.Errorf("a rule in a listed section is unlisted too: %v", unlisted)
	}
}

func TestFromLiveImportPlacesEverythingByName(t *testing.T) {
	f := newFakePolicy()
	apply(t, f, items(ruleItem("a", "allow", 10), sectionItem("s", 20, rule("x", "allow", 10), rule("y", "allow", 20))), none, nil)

	placements, unlisted := fromLive(t, f, none)
	if len(unlisted.Elements()) != 0 {
		t.Errorf("an import places every live item, got unlisted %v", unlisted)
	}
	for name, want := range map[string]int64{"a": 10, "Title of s": 20, "Default": 30} {
		if pos, _ := placementAt(t, placements, name).Attributes()["position"].(types.Int64); pos.ValueInt64() != want {
			t.Errorf("%s: got position %v, want %d", name, pos, want)
		}
	}
	rules, _ := placementAt(t, placements, "Title of s").Attributes()["rules"].(types.Map)
	if len(rules.Elements()) != 2 {
		t.Errorf("got %v", rules)
	}
}

func TestFromLiveKeysTwoItemsOfOneNameApart(t *testing.T) {
	f := newFakePolicy()
	f.insertTopLevel(fakeRow{id: "r1", name: "same", kind: "Rule", action: "allow"})
	f.insertTopLevel(fakeRow{id: "r2", name: "same", kind: "Rule", action: "allow"})

	placements, _ := fromLive(t, f, none)
	if _, ok := placements.Elements()["same"]; !ok {
		t.Errorf("got %v", placements)
	}
	if _, ok := placements.Elements()["same#r2"]; !ok {
		t.Errorf("the second is told apart by its id: %v", placements)
	}
}
