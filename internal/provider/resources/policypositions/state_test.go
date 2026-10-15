// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions_test

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	pp "github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/policypositions"
)

func described(priority int64, id, description string) pp.RuleModel {
	r := ruleBlock(priority, id)
	r.Description = types.StringValue(description)
	return r
}

// A description is client-side only, so the live policy never has one. Every one
// in the state has to come from the configuration, at all three levels.
func TestStateFromAPICarriesDescriptions(t *testing.T) {
	current := pp.Model{
		Rule: []pp.RuleModel{described(3, "c", "top rule")},
		Section: []pp.SectionModel{{
			Priority:    types.Int64Value(1),
			Id:          types.StringValue("s"),
			Description: types.StringValue("the section"),
			Rule:        []pp.RuleModel{described(2, "b", "nested rule")},
		}},
	}
	live := []pp.PolicyItem{liveSection("s"), liveRule("b", "s"), liveRule("c", "")}

	got := pp.StateFromAPI(live, current)

	if len(got.Rule) != 1 || len(got.Section) != 1 || len(got.Section[0].Rule) != 1 {
		t.Fatalf("unexpected shape: %d top rules, %d sections", len(got.Rule), len(got.Section))
	}
	if d := got.Rule[0].Description.ValueString(); d != "top rule" {
		t.Errorf("top-level rule description = %q, want %q", d, "top rule")
	}
	if d := got.Section[0].Description.ValueString(); d != "the section" {
		t.Errorf("section description = %q, want %q", d, "the section")
	}
	if d := got.Section[0].Rule[0].Description.ValueString(); d != "nested rule" {
		t.Errorf("nested rule description = %q, want %q", d, "nested rule")
	}
}

// The whole point of the attribute: when two rules swap, the label stays with
// the rule and only the priority changes.
func TestStateFromAPIDescriptionFollowsID(t *testing.T) {
	current := pp.Model{Rule: []pp.RuleModel{
		described(1, "a", "block file download"),
		described(2, "b", "allow internal tools"),
	}}
	live := []pp.PolicyItem{liveRule("b", ""), liveRule("a", "")}

	got := pp.StateFromAPI(live, current).Rule

	want := []pp.RuleModel{
		described(1, "b", "allow internal tools"),
		described(2, "a", "block file download"),
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("rules (-want +got):\n%s", diff)
	}
}

// Optional: a block without a description has to come back null. An empty
// string would be a change from the configuration and a plan diff forever.
func TestStateFromAPIDescriptionNullWhenUnset(t *testing.T) {
	current := pp.Model{
		Rule: []pp.RuleModel{ruleBlock(2, "r")},
		Section: []pp.SectionModel{{
			Priority: types.Int64Value(1),
			Id:       types.StringValue("s"),
			Rule:     []pp.RuleModel{ruleBlock(3, "n")},
		}},
	}
	live := []pp.PolicyItem{liveSection("s"), liveRule("n", "s"), liveRule("r", "")}

	got := pp.StateFromAPI(live, current)

	if !got.Rule[0].Description.IsNull() {
		t.Errorf("top-level rule description = %v, want null", got.Rule[0].Description)
	}
	if !got.Section[0].Description.IsNull() {
		t.Errorf("section description = %v, want null", got.Section[0].Description)
	}
	if !got.Section[0].Rule[0].Description.IsNull() {
		t.Errorf("nested rule description = %v, want null", got.Section[0].Rule[0].Description)
	}
}

// Nesting comes from the live policy, so a rule someone moved into a section
// comes back nested. Its description is looked up by id, not by where the
// configuration had put it.
func TestStateFromAPIDescriptionSurvivesRelocation(t *testing.T) {
	current := pp.Model{
		Rule: []pp.RuleModel{described(2, "r", "moved rule")},
		Section: []pp.SectionModel{{
			Priority: types.Int64Value(1),
			Id:       types.StringValue("s"),
		}},
	}
	live := []pp.PolicyItem{liveSection("s"), liveRule("r", "s")}

	got := pp.StateFromAPI(live, current)

	if len(got.Rule) != 0 || len(got.Section[0].Rule) != 1 {
		t.Fatalf("rule did not relocate: %d top rules, %d nested", len(got.Rule), len(got.Section[0].Rule))
	}
	if d := got.Section[0].Rule[0].Description.ValueString(); d != "moved rule" {
		t.Errorf("relocated rule description = %q, want %q", d, "moved rule")
	}
}

// The description is for the practitioner. If it reached the request body, the
// API would reject an unknown field, or worse accept it silently.
func TestBodyIgnoresDescription(t *testing.T) {
	live := []pp.PolicyItem{liveRule("a", ""), liveRule("b", "")}
	plain := pp.Model{
		PolicyType: types.StringValue("sign-in"),
		Rule:       []pp.RuleModel{ruleBlock(1, "b"), ruleBlock(2, "a")},
	}
	labelled := pp.Model{
		PolicyType: types.StringValue("sign-in"),
		Rule:       []pp.RuleModel{described(1, "b", "second"), described(2, "a", "first")},
	}

	var diags diag.Diagnostics
	want, ok := pp.BodyFromPlan(context.Background(), plain, live, &diags)
	if !ok {
		t.Fatalf("plain plan rejected: %v", diags)
	}
	got, ok := pp.BodyFromPlan(context.Background(), labelled, live, &diags)
	if !ok {
		t.Fatalf("labelled plan rejected: %v", diags)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("description changed the request (-plain +labelled):\n%s", diff)
	}
}
