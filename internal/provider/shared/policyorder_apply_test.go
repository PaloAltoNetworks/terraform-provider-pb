// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

func target(f *fakePolicy) shared.OrderTarget {
	return shared.OrderTarget{Policy: "fake-" + t0name(f), API: f, Adapter: f, BaselineLast: true}
}

func t0name(f *fakePolicy) string { return strings.ReplaceAll(f.layout(), " ", "-") }

// apply plans the configuration against the prior state and applies it to the top level, the way a policy resource does, and returns the state it leaves.
func apply(t *testing.T, f *fakePolicy, cfg types.List, prior types.Map, gone map[string]string) types.Map {
	t.Helper()
	nodes, complete := nodesOf(cfg, prior)
	if !complete {
		t.Fatal("the configuration must be fully known")
	}
	got, err := shared.ApplyOrder(t.Context(), target(f), "", "the policy", nodes, shared.IndexPlacements(prior), gone)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return tt.PlacementsOf(got, true)
}

func (f *fakePolicy) takeCalls() { f.calls = nil }

func wantCalls(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("calls:\ngot  %q\nwant %q", got, want)
	}
}

var none = types.MapNull(tt.Placement)

func TestApplyCreatesEverythingAndPutsItInOrder(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(
		ruleItem("b", "allow", 20),
		sectionItem("s", 10, rule("x", "allow", 10), rule("y", "block", 20)),
		ruleItem("a", "allow", 5),
	), none, nil)
	_ = state

	if got, want := f.layout(), "a Title of s[x y] b *Default"; got != want {
		t.Errorf("layout:\ngot  %s\nwant %s", got, want)
	}
	if f.puts != 1 {
		t.Errorf("one order call for the whole policy, got %d", f.puts)
	}
	for name, p := range state.Elements() {
		if id, ok := p.(types.Object).Attributes()["item_id"].(types.String); !ok || id.IsUnknown() || id.IsNull() {
			t.Errorf("%s has no id after apply", name)
		}
	}
}

func TestApplyKeepsWhatTheWriteStoredAsTheContent(t *testing.T) {
	f := newFakePolicy()
	f.storedAction = "block"
	state := apply(t, f, items(ruleItem("a", "allow", 10)), none, nil)

	content, _ := placementAt(t, state, "a").Attributes()["content"].(types.Object)
	if got := str(t, content.Attributes()["action"]); got != "block" {
		t.Errorf("the state must hold the stored content, not the planned one: got %q", got)
	}
}

func TestApplyKeepsTheIDOfARuleThatWasCreatedBeforeTheFailure(t *testing.T) {
	f := newFakePolicy()
	f.failAfterCreate = true
	nodes, _ := nodesOf(items(ruleItem("a", "allow", 10)), none)

	got, err := shared.ApplyOrder(t.Context(), target(f), "", "the policy", nodes, shared.IndexPlacements(none), nil)
	if err == nil {
		t.Fatal("want the failure")
	}
	ids := shared.PlannedIDs(got)
	if len(ids) != 1 {
		t.Fatalf("the created rule's id must survive so that it can be cleaned up, got %v", ids)
	}
	if err := shared.DeleteOrderContents(t.Context(), target(f), "", ids); err != nil {
		t.Fatal(err)
	}
	if got, want := f.layout(), "*Default"; got != want {
		t.Errorf("the half-created rule is deleted: got %s, want %s", got, want)
	}
}

func TestApplyWhenNothingChangedWritesNothing(t *testing.T) {
	f := newFakePolicy()
	cfg := items(ruleItem("a", "allow", 10), sectionItem("s", 20, rule("x", "allow", 10)))
	state := apply(t, f, cfg, none, nil)
	f.takeCalls()

	apply(t, f, cfg, state, nil)
	wantCalls(t, f.calls)
}

func TestApplyRenumberingAloneWritesNothing(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20)), none, nil)
	f.takeCalls()

	apply(t, f, items(ruleItem("a", "allow", 100), ruleItem("b", "allow", 200)), state, nil)
	wantCalls(t, f.calls)
}

func TestApplyUpdatesOnlyWhatChanged(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20)), none, nil)
	f.takeCalls()

	apply(t, f, items(ruleItem("a", "allow", 10), ruleItem("b", "block", 20)), state, nil)
	wantCalls(t, f.calls, "update-rule b")
}

func TestApplyReorderingIsOneCallAndKeepsTheIds(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20)), none, nil)
	f.takeCalls()
	before := f.rows[0].id

	state = apply(t, f, items(ruleItem("b", "allow", 10), ruleItem("a", "allow", 20)), state, nil)
	wantCalls(t, f.calls, "put-policy")
	if got, want := f.layout(), "b a *Default"; got != want {
		t.Errorf("layout: got %s, want %s", got, want)
	}
	if id, _ := placementAt(t, state, "a").Attributes()["item_id"].(types.String); id.ValueString() != before {
		t.Errorf("a changed id from %s to %s", before, id.ValueString())
	}
}

func TestApplyMovesARuleBetweenSectionsWithoutRecreatingIt(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(
		sectionItem("s", 10, rule("x", "allow", 10), rule("y", "allow", 20)),
		sectionItem("t", 20, rule("z", "allow", 10)),
	), none, nil)
	f.takeCalls()

	apply(t, f, items(
		sectionItem("s", 10, rule("y", "allow", 20)),
		sectionItem("t", 20, rule("z", "allow", 10), rule("x", "allow", 20)),
	), state, nil)
	wantCalls(t, f.calls, "put-policy")
	if got, want := f.layout(), "Title of s[y] Title of t[z x] *Default"; got != want {
		t.Errorf("layout: got %s, want %s", got, want)
	}
}

func TestApplyDeletesWhatIsNoLongerListedAndTheStrays(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20), sectionItem("s", 30)), none, nil)
	stray := f.strangerRule("made-in-the-ui")
	f.takeCalls()

	apply(t, f, items(ruleItem("a", "allow", 10)), state, map[string]string{stray: "rule made-in-the-ui"})
	if got, want := f.layout(), "a *Default"; got != want {
		t.Errorf("layout: got %s, want %s", got, want)
	}
	last := f.calls[len(f.calls)-1]
	if !strings.HasPrefix(last, "delete-section") {
		t.Errorf("sections are deleted after rules, calls: %q", f.calls)
	}
}

func TestApplyKeepsAnItemMadeSinceThePlanWhereItIs(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20)), none, nil)
	f.strangerRule("late")
	f.takeCalls()

	apply(t, f, items(ruleItem("b", "allow", 10), ruleItem("a", "allow", 20)), state, nil)
	if got, want := f.layout(), "b a late *Default"; got != want {
		t.Errorf("an unlisted item follows what is listed: got %s, want %s", got, want)
	}
}

func TestApplyRetriesWhenThePolicyChangesWhileItIsOrdered(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20)), none, nil)
	f.takeCalls()
	f.puts = 0
	once := false
	f.beforePut = func(p *fakePolicy) {
		if !once {
			once = true
			p.strangerRule("raced")
		}
	}

	apply(t, f, items(ruleItem("b", "allow", 10), ruleItem("a", "allow", 20)), state, nil)
	if f.puts != 2 {
		t.Errorf("the first order is rejected as incomplete and the second succeeds, got %d calls", f.puts)
	}
	if got, want := f.layout(), "b a raced *Default"; got != want {
		t.Errorf("layout: got %s, want %s", got, want)
	}
}

func TestApplyGivesUpWhenThePolicyNeverSettles(t *testing.T) {
	f := newFakePolicy()
	state := apply(t, f, items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20)), none, nil)
	f.beforePut = func(p *fakePolicy) { p.strangerRule("again") }

	nodes, _ := nodesOf(items(ruleItem("b", "allow", 10), ruleItem("a", "allow", 20)), state)
	_, err := shared.ApplyOrder(t.Context(), target(f), "", "the policy", nodes, shared.IndexPlacements(state), nil)
	if err == nil || !strings.Contains(err.Error(), "kept changing") {
		t.Fatalf("got %v", err)
	}
}

func TestApplySectionFailsWhenAnotherContainerTookARule(t *testing.T) {
	f := newFakePolicy()
	apply(t, f, items(sectionItem("s", 10)), none, nil)
	id := sectionIDOf(f, "Title of s")
	f.afterSectionPut = func(p *fakePolicy) {
		i := slices.IndexFunc(p.rows, func(r fakeRow) bool { return r.name == "y" })
		taken := p.rows[i]
		taken.sectionID = ""
		p.rows = slices.Delete(p.rows, i, i+1)
		p.insertTopLevel(taken)
	}
	nodes, _ := shared.BuildOrderNodes(shared.ParseOrderRules(ruleList(rule("x", "allow", 20), rule("y", "allow", 10))), "", shared.IndexPlacements(none).Carry)
	setContent(nodes)
	_, err := shared.ApplyOrder(t.Context(), target(f), id, "the section", nodes, shared.IndexPlacements(none), nil)
	if err == nil || !strings.Contains(err.Error(), "listed by another container") {
		t.Fatalf("got %v", err)
	}
}

func sectionIDOf(f *fakePolicy, title string) string {
	for _, r := range f.rows {
		if r.kind == "Section" && r.name == title {
			return r.id
		}
	}
	return ""
}

// applySection applies rules to one section the way a section resource does.
func applySection(t *testing.T, f *fakePolicy, sectionID string, rules types.List, prior types.Map) types.Map {
	t.Helper()
	nodes, complete := shared.BuildOrderNodes(shared.ParseOrderRules(rules), "", shared.IndexPlacements(prior).Carry)
	if !complete {
		t.Fatal("the rules must be fully known")
	}
	setContent(nodes)
	got, err := shared.ApplyOrder(t.Context(), target(f), sectionID, "the section", nodes, shared.IndexPlacements(prior), nil)
	if err != nil {
		t.Fatalf("apply section: %v", err)
	}
	return tt.PlacementsOf(got, true)
}

func TestApplySectionOrdersItsRulesWithTheSectionCall(t *testing.T) {
	f := newFakePolicy()
	apply(t, f, items(sectionItem("s", 10), ruleItem("a", "allow", 20)), none, nil)
	id := sectionIDOf(f, "Title of s")
	f.takeCalls()

	state := applySection(t, f, id, ruleList(rule("x", "allow", 10), rule("y", "allow", 20)), none)
	if got, want := f.layout(), "Title of s[x y] a *Default"; got != want {
		t.Errorf("layout: got %s, want %s", got, want)
	}
	wantCalls(t, f.calls, "create-rule x", "create-rule y")

	f.takeCalls()
	state = applySection(t, f, id, ruleList(rule("y", "allow", 10), rule("x", "allow", 20)), state)
	wantCalls(t, f.calls, "put-section "+id)

	f.takeCalls()
	applySection(t, f, id, ruleList(rule("y", "allow", 100), rule("x", "allow", 200)), state)
	wantCalls(t, f.calls)
}

func TestDeleteOrderContentsDeletesRulesThenSectionsOfTheContainerOnly(t *testing.T) {
	f := newFakePolicy()
	apply(t, f, items(ruleItem("a", "allow", 10), sectionItem("s", 20, rule("x", "allow", 10)), ruleItem("keep", "allow", 30)), none, nil)
	f.takeCalls()
	ids := map[string]bool{}
	for _, r := range f.rows {
		if r.name == "a" || r.name == "x" || r.name == "Title of s" {
			ids[r.id] = true
		}
	}

	if err := shared.DeleteOrderContents(t.Context(), target(f), "", ids); err != nil {
		t.Fatal(err)
	}
	if got, want := f.layout(), "keep *Default"; got != want {
		t.Errorf("layout: got %s, want %s", got, want)
	}
	if !strings.HasPrefix(f.calls[len(f.calls)-1], "delete-section") {
		t.Errorf("the section goes after its rules: %q", f.calls)
	}
}
