// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

// A listed item keeps its label; an unlisted one is out-of-band, goes last
// whatever its live position, and shows the API's name. A section's rules and
// the baseline are not part of items.
func TestStateFromAPI(t *testing.T) {
	t.Parallel()

	current := Model{
		PolicyType: types.StringValue("sign-in"),
		Items: []ItemModel{
			{Type: types.StringValue("rule"), Id: types.StringValue("0RLa"), Name: types.StringValue("label a")},
			{Type: types.StringValue("section"), Id: types.StringValue("0SRs"), Name: types.StringValue("label s")},
		},
	}
	live := []PolicyItem{
		{Type: TypeRule, Id: "0RLoob", Name: "created in the dashboard"},
		{Type: TypeSection, Id: "0SRs", Name: "real s"},
		{Type: TypeRule, Id: "0RLin", Name: "inside", Section: &SectionRef{Id: "0SRs"}},
		{Type: TypeRule, Id: "0RLa", Name: "real a"},
		{Type: TypeRule, Id: "0RLbaseline", Name: "Default rule", IsBaseline: true},
	}

	got := StateFromAPI(live, current)

	if got.Id.ValueString() != "sign-in" || got.PolicyType.ValueString() != "sign-in" {
		t.Errorf("id and policy_type: got %s %s, want sign-in", got.Id, got.PolicyType)
	}
	want := []ItemModel{
		{Type: types.StringValue("section"), Id: types.StringValue("0SRs"), Name: types.StringValue("label s")},
		{Type: types.StringValue("rule"), Id: types.StringValue("0RLa"), Name: types.StringValue("label a")},
		{Type: types.StringValue("rule"), Id: types.StringValue("0RLoob"), Name: types.StringValue("created in the dashboard")},
	}
	if len(got.Items) != len(want) {
		t.Fatalf("items: got %d, want %d: %+v", len(got.Items), len(want), got.Items)
	}
	for i := range want {
		if !got.Items[i].Type.Equal(want[i].Type) || !got.Items[i].Id.Equal(want[i].Id) || !got.Items[i].Name.Equal(want[i].Name) {
			t.Errorf("items[%d]: got %s %s %s, want %s %s %s", i,
				got.Items[i].Type, got.Items[i].Id, got.Items[i].Name, want[i].Type, want[i].Id, want[i].Name)
		}
	}
}

// After import there is no prior items, so everything is unknown and keeps the live order.
func TestStateFromAPIAfterImport(t *testing.T) {
	t.Parallel()

	current := Model{PolicyType: types.StringValue("sign-in"), Items: []ItemModel{}}
	live := []PolicyItem{
		{Type: TypeRule, Id: "0RLb", Name: "b"},
		{Type: TypeRule, Id: "0RLa", Name: "a"},
	}

	got := StateFromAPI(live, current)

	if len(got.Items) != 2 || got.Items[0].Id.ValueString() != "0RLb" || got.Items[1].Id.ValueString() != "0RLa" {
		t.Errorf("items: got %+v, want b then a", got.Items)
	}
	if got.Items[0].Name.ValueString() != "b" {
		t.Errorf("name: got %s, want the API's name", got.Items[0].Name)
	}
}
