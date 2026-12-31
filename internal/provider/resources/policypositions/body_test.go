// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
)

func TestOutOfBand(t *testing.T) {
	t.Parallel()

	items := []ItemModel{
		{Type: types.StringValue("rule"), Id: types.StringValue("0RLa"), Name: types.StringValue("a")},
		{Type: types.StringValue("section"), Id: types.StringValue("0SRs"), Name: types.StringValue("s")},
	}
	live := []PolicyItem{
		{Type: TypeRule, Id: "0RLoob"},
		{Type: TypeRule, Id: "0RLa"},
		{Type: TypeSection, Id: "0SRs"},
		{Type: TypeRule, Id: "0RLinside", Section: &SectionRef{Id: "0SRs"}},
		{Type: TypeSection, Id: "0SRoob"},
		{Type: TypeRule, Id: "0RLbaseline", IsBaseline: true},
	}

	rules, sections := OutOfBand(items, live)

	if len(rules) != 1 || rules[0].Id != "0RLoob" {
		t.Errorf("rules: got %+v, want only 0RLoob (a section's rules and the baseline are not out-of-band)", rules)
	}
	if len(sections) != 1 || sections[0].Id != "0SRoob" {
		t.Errorf("sections: got %+v, want only 0SRoob", sections)
	}
}

func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	items := []ItemModel{
		{Type: types.StringValue("section"), Id: types.StringValue("0SRs"), Name: types.StringValue("s")},
		{Type: types.StringValue("rule"), Id: types.StringValue("0RLb"), Name: types.StringValue("b")},
		{Type: types.StringValue("rule"), Id: types.StringValue("0RLa"), Name: types.StringValue("a")},
	}
	live := []PolicyItem{
		{Type: TypeRule, Id: "0RLa"},
		{Type: TypeRule, Id: "0RLb"},
		{Type: TypeSection, Id: "0SRs"},
		{Type: TypeRule, Id: "0RLin1", Section: &SectionRef{Id: "0SRs"}},
		{Type: TypeRule, Id: "0RLin2", Section: &SectionRef{Id: "0SRs"}},
		{Type: TypeRule, Id: "0RLbaseline", IsBaseline: true},
	}

	testkit.AssertBodyJSON(t, BodyFromPlan(items, live), `{"positions":[
		{"type":"Section","id":"0SRs"},
		{"type":"Rule","id":"0RLin1","sectionId":"0SRs"},
		{"type":"Rule","id":"0RLin2","sectionId":"0SRs"},
		{"type":"Rule","id":"0RLb"},
		{"type":"Rule","id":"0RLa"},
		{"type":"Rule","id":"0RLbaseline"}
	]}`)
}

// A rule listed at the top level leaves its section, so it must not also be sent inside it.
func TestBodyFromPlanMovesRuleOutOfSection(t *testing.T) {
	t.Parallel()

	items := []ItemModel{
		{Type: types.StringValue("section"), Id: types.StringValue("0SRs"), Name: types.StringValue("s")},
		{Type: types.StringValue("rule"), Id: types.StringValue("0RLout"), Name: types.StringValue("out")},
	}
	live := []PolicyItem{
		{Type: TypeSection, Id: "0SRs"},
		{Type: TypeRule, Id: "0RLout", Section: &SectionRef{Id: "0SRs"}},
		{Type: TypeRule, Id: "0RLbaseline", IsBaseline: true},
	}

	testkit.AssertBodyJSON(t, BodyFromPlan(items, live), `{"positions":[
		{"type":"Section","id":"0SRs"},
		{"type":"Rule","id":"0RLout"},
		{"type":"Rule","id":"0RLbaseline"}
	]}`)
}

func TestConverged(t *testing.T) {
	t.Parallel()

	sectionId := "0SRs"
	body := Body{Positions: []Position{
		{Type: TypeSection, Id: "0SRs"},
		{Type: TypeRule, Id: "0RLin", SectionId: &sectionId},
		{Type: TypeRule, Id: "0RLa"},
	}}

	same := []PolicyItem{
		{Type: TypeSection, Id: "0SRs"},
		{Type: TypeRule, Id: "0RLin", Section: &SectionRef{Id: "0SRs"}},
		{Type: TypeRule, Id: "0RLa"},
	}
	if !Converged(body, same) {
		t.Error("same order and membership: want converged")
	}

	reordered := []PolicyItem{
		{Type: TypeRule, Id: "0RLa"},
		{Type: TypeSection, Id: "0SRs"},
		{Type: TypeRule, Id: "0RLin", Section: &SectionRef{Id: "0SRs"}},
	}
	if Converged(body, reordered) {
		t.Error("reordered: want not converged")
	}

	// Same sequence of ids, but a is inside the section rather than standalone.
	wrongMembership := []PolicyItem{
		{Type: TypeSection, Id: "0SRs"},
		{Type: TypeRule, Id: "0RLin", Section: &SectionRef{Id: "0SRs"}},
		{Type: TypeRule, Id: "0RLa", Section: &SectionRef{Id: "0SRs"}},
	}
	if Converged(body, wrongMembership) {
		t.Error("a standalone rule live inside a section: want not converged")
	}
}
