// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/hashicorp/terraform-plugin-framework/types"

	pp "github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/policypositions"
)

func ruleBlock(priority int64, id string) pp.RuleModel {
	return pp.RuleModel{Priority: types.Int64Value(priority), Id: types.StringValue(id)}
}

// Items is where the nesting collapses. Everything downstream works on the flat
// form, so this is the only place that knows blocks exist.
func TestItemsFlattens(t *testing.T) {
	// Deliberately written out of order, and with the section's rule numbered
	// between two top-level ones: priority decides, not block order.
	m := pp.Model{
		Rule: []pp.RuleModel{ruleBlock(4, "d"), ruleBlock(1, "a")},
		Section: []pp.SectionModel{{
			Priority: types.Int64Value(2),
			Id:       types.StringValue("s"),
			Rule:     []pp.RuleModel{ruleBlock(3, "c")},
		}},
	}

	want := []pp.Item{
		{Priority: 1, Type: pp.TypeRule, Id: "a"},
		{Priority: 2, Type: pp.TypeSection, Id: "s"},
		// A nested rule takes its parent's id: that is the whole of membership.
		{Priority: 3, Type: pp.TypeRule, Id: "c", SectionId: "s"},
		{Priority: 4, Type: pp.TypeRule, Id: "d"},
	}
	if diff := cmp.Diff(want, pp.Items(m)); diff != "" {
		t.Errorf("flattened (-want +got):\n%s", diff)
	}
}

// A section carries no SectionId of its own: sections cannot nest.
func TestItemsSectionIsTopLevel(t *testing.T) {
	m := pp.Model{Section: []pp.SectionModel{{
		Priority: types.Int64Value(1),
		Id:       types.StringValue("s"),
	}}}

	got := pp.Items(m)
	if len(got) != 1 {
		t.Fatalf("expected 1 item, got %d", len(got))
	}
	if got[0].SectionId != "" {
		t.Errorf("section carries SectionId %q, want empty", got[0].SectionId)
	}
}
