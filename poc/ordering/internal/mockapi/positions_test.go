// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi_test

import (
	"errors"
	"strings"
	"testing"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

func at(n int64) *int64 { return &n }

func ruleAt(t *testing.T, c *mockapi.Client, name, section string, pos int64) string {
	t.Helper()
	r, err := c.CreateRuleAt(pol, mockapi.RuleInput{Name: name, Action: "allow", Enabled: true}, section, at(pos))
	if err != nil {
		t.Fatalf("create %s at %d: %v", name, pos, err)
	}
	return r.ID
}

func sectionAt(t *testing.T, c *mockapi.Client, name string, pos int64) string {
	t.Helper()
	s, err := c.CreateSectionAt(pol, mockapi.SectionInput{Name: name}, at(pos))
	if err != nil {
		t.Fatalf("create section %s at %d: %v", name, pos, err)
	}
	return s.ID
}

func TestPositionsNeedTheExtension(t *testing.T) {
	c := newClient(t)
	if _, err := c.CreateRuleAt(pol, mockapi.RuleInput{Name: "a", Action: "allow"}, "", at(10)); !errors.Is(err, mockapi.ErrExtensionDisabled) {
		t.Errorf("without the extension, positions are unavailable as on the real API: %v", err)
	}
}

func TestPositionsSortEachContainer(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	ruleAt(t, c, "c", "", 30)
	ruleAt(t, c, "a", "", 10)
	s := sectionAt(t, c, "S", 20)
	ruleAt(t, c, "y", s, 20)
	ruleAt(t, c, "x", s, 10)
	if got := order(t, c); got != "a,[S:x,y],c" {
		t.Errorf("got %s", got)
	}
}

// The heart of option C: an insert needs no other item to change.
func TestInsertInGapTouchesNothingElse(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	ruleAt(t, c, "a", "", 10)
	ruleAt(t, c, "b", "", 20)
	before, _ := c.ListOrder(pol)
	ruleAt(t, c, "new", "", 15)
	after, _ := c.ListOrder(pol)
	if got := order(t, c); got != "a,new,b" {
		t.Fatalf("got %s", got)
	}
	posOf := func(es []mockapi.OrderEntry, name string) int64 {
		for _, e := range es {
			if e.Name == name {
				return *e.Position
			}
		}
		return -1
	}
	for _, n := range []string{"a", "b"} {
		if posOf(before, n) != posOf(after, n) {
			t.Errorf("%s's stored position changed on an unrelated insert", n)
		}
	}
}

func TestPositionScopeIsPerContainer(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	ruleAt(t, c, "a", "", 10)
	s := sectionAt(t, c, "S", 20)
	ruleAt(t, c, "x", s, 10) // same number as a, different container
	if got := order(t, c); got != "a,[S:x]" {
		t.Errorf("got %s", got)
	}
}

func TestTieRejectedNamingTheHolder(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	ruleAt(t, c, "allow_admins", "", 10)
	_, err := c.CreateRuleAt(pol, mockapi.RuleInput{Name: "b", Action: "allow"}, "", at(10))
	if !errors.Is(err, mockapi.ErrPositionTaken) || !strings.Contains(err.Error(), "allow_admins") {
		t.Errorf("want ErrPositionTaken naming the holder, got %v", err)
	}
	// Sections share the top-level scale with top-level rules.
	if _, err := c.CreateSectionAt(pol, mockapi.SectionInput{Name: "S"}, at(10)); !errors.Is(err, mockapi.ErrPositionTaken) {
		t.Errorf("a section tying with a top-level rule must be rejected, got %v", err)
	}
}

func TestPositionTakenBy(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	a := ruleAt(t, c, "a", "", 10)
	got, err := c.PositionTakenBy(pol, "", 10, "")
	if err != nil || got.ID != a || got.Name != "a" {
		t.Errorf("got %+v, %v", got, err)
	}
	if got, _ := c.PositionTakenBy(pol, "", 10, a); got.ID != "" {
		t.Errorf("an item does not tie with itself: %+v", got)
	}
	if got, _ := c.PositionTakenBy(pol, "", 20, ""); got.ID != "" {
		t.Errorf("free position reported taken: %+v", got)
	}
}

func TestPlaceRuleMovesBetweenContainers(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	a := ruleAt(t, c, "a", "", 10)
	s := sectionAt(t, c, "S", 20)
	ruleAt(t, c, "x", s, 10)
	ruleAt(t, c, "b", "", 30)

	if _, err := c.PlaceRule(pol, a, s, 20); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "[S:x,a],b" {
		t.Errorf("into section: got %s", got)
	}
	if _, err := c.PlaceRule(pol, a, "", 40); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "[S:x],b,a" {
		t.Errorf("back out: got %s", got)
	}
	// Re-placing at its own position is not a tie.
	if _, err := c.PlaceRule(pol, a, "", 40); err != nil {
		t.Errorf("re-placing an item at its own position: %v", err)
	}
}

func TestPlaceSectionCarriesRules(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	ruleAt(t, c, "a", "", 10)
	s := sectionAt(t, c, "S", 20)
	ruleAt(t, c, "x", s, 10)
	if _, err := c.PlaceSection(pol, s, 5); err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "[S:x],a" {
		t.Errorf("got %s", got)
	}
}

func TestNilPositionGoesLast(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	ruleAt(t, c, "a", "", 25)
	r, err := c.CreateRuleAt(pol, mockapi.RuleInput{Name: "b", Action: "allow"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if *r.Position != 35 || order(t, c) != "a,b" {
		t.Errorf("got position %d, order %s", *r.Position, order(t, c))
	}
}

func TestOrderingModesDoNotMix(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	ruleAt(t, c, "a", "", 10)
	if _, err := c.CreateRule(pol, mockapi.RuleInput{Name: "b", Action: "allow"}, nil); !errors.Is(err, mockapi.ErrWrongOrdering) {
		t.Errorf("manual create on a positioned policy: %v", err)
	}

	m := newClient(t, mockapi.ExtPositions)
	mustRule(t, m, "a", nil)
	if _, err := m.CreateRuleAt(pol, mockapi.RuleInput{Name: "b", Action: "allow"}, "", at(10)); !errors.Is(err, mockapi.ErrWrongOrdering) {
		t.Errorf("positioned create on a manual policy with items: %v", err)
	}
}

func TestConvertNumbersInCurrentOrder(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions)
	mustRule(t, c, "b", nil)
	s := mustSection(t, c, "S", bottom())
	mustRule(t, c, "x", &mockapi.Placement{Where: mockapi.Bottom, SectionID: s})
	mustRule(t, c, "a", nil)
	if err := c.ConvertToPositionOrdering(pol); err != nil {
		t.Fatal(err)
	}
	es, _ := c.ListOrder(pol)
	var got []string
	for _, e := range es {
		got = append(got, e.Name+"="+itoa(*e.Position))
	}
	if strings.Join(got, ",") != "a=10,b=20,S=30,x=10" || order(t, c) != "a,b,[S:x]" {
		t.Errorf("got %v", got)
	}
}

func TestReleaseRulesInPositionedPolicy(t *testing.T) {
	c := newClient(t, mockapi.ExtPositions, mockapi.ExtReleaseSectionRules)
	ruleAt(t, c, "a", "", 10)
	s := sectionAt(t, c, "S", 20)
	ruleAt(t, c, "x", s, 10)
	if err := c.DeleteSection(pol, s); err != nil {
		t.Fatal(err)
	}
	r, _ := c.ListOrder(pol)
	if order(t, c) != "a,x" || *r[1].Position != 20 {
		t.Errorf("released rule goes after the last top-level item: %s, %+v", order(t, c), r)
	}
}

func TestReplacePolicy(t *testing.T) {
	c := newClient(t, mockapi.ExtReplacePolicy)
	if _, err := newClient(t).ReplacePolicy(pol, nil); !errors.Is(err, mockapi.ErrExtensionDisabled) {
		t.Errorf("needs the extension: %v", err)
	}
	a := mustRule(t, c, "a", bottom())
	gone := mustRule(t, c, "gone", bottom())
	s := mustSection(t, c, "S", bottom())

	p, err := c.ReplacePolicy(pol, []mockapi.TreeItem{
		{Section: &mockapi.SectionSpec{ID: s, SectionInput: mockapi.SectionInput{Name: "S"}, Rules: []mockapi.RuleSpec{
			{ID: a, RuleInput: mockapi.RuleInput{Name: "a2", Action: "block"}},
		}}},
		{Rule: &mockapi.RuleSpec{RuleInput: mockapi.RuleInput{Name: "new", Action: "allow"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := order(t, c); got != "[S:a2],new" {
		t.Errorf("got %s", got)
	}
	if p.Items[0].Section.Rules[0].ID != a {
		t.Errorf("a kept rule keeps its id")
	}
	if _, err := c.GetRule(pol, gone); !errors.Is(err, mockapi.ErrNotFound) {
		t.Errorf("an omitted rule is deleted: %v", err)
	}
	if _, err := c.ReplacePolicy(pol, []mockapi.TreeItem{{Rule: &mockapi.RuleSpec{ID: s, RuleInput: mockapi.RuleInput{Name: "x", Action: "allow"}}}}); !errors.Is(err, mockapi.ErrNotFound) {
		t.Errorf("a section id used as a rule id is rejected: %v", err)
	}
	if got := order(t, c); got != "[S:a2],new" {
		t.Errorf("a rejected replace changes nothing: %s", got)
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
