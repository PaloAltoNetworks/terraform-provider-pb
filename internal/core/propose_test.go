// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core_test

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
)

func proposeSchema() schema.Schema {
	return schema.Schema{Attributes: map[string]schema.Attribute{
		"id":          schema.StringAttribute{Computed: true},
		"name":        schema.StringAttribute{Required: true},
		"description": schema.StringAttribute{Optional: true},
		"mode":        schema.StringAttribute{Optional: true, Computed: true},
		"tracking": schema.SingleNestedAttribute{Optional: true, Computed: true, Attributes: map[string]schema.Attribute{
			"log": schema.BoolAttribute{Optional: true, Computed: true},
		}},
	}}
}

func ruleValue(s schema.Schema, id, description, mode any, logAttr any) tftypes.Value {
	trackingType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"log": tftypes.Bool}}
	tracking := tftypes.NewValue(trackingType, nil)
	if logAttr != nil {
		tracking = tftypes.NewValue(trackingType, map[string]tftypes.Value{"log": tftypes.NewValue(tftypes.Bool, logAttr)})
	}
	return tftypes.NewValue(s.Type().TerraformType(context.Background()), map[string]tftypes.Value{
		"id":          tftypes.NewValue(tftypes.String, id),
		"name":        tftypes.NewValue(tftypes.String, "a"),
		"description": tftypes.NewValue(tftypes.String, description),
		"mode":        tftypes.NewValue(tftypes.String, mode),
		"tracking":    tracking,
	})
}

func TestProposeTakesAComputedValueTheConfigurationLeavesOutFromThePrior(t *testing.T) {
	s := proposeSchema()
	config := ruleValue(s, nil, nil, nil, nil)
	prior := ruleValue(s, "id-1", "was described", "active", true)

	got, err := core.Propose(t.Context(), s, config, prior)
	if err != nil {
		t.Fatal(err)
	}
	want := ruleValue(s, "id-1", nil, "active", true)
	if !got.Equal(want) {
		t.Errorf("computed values come from the prior, a value that is not computed stays null.\ngot  %v\nwant %v", got, want)
	}
}

func TestProposeKeepsAConfiguredValue(t *testing.T) {
	s := proposeSchema()
	config := ruleValue(s, nil, "described", "passive", false)
	prior := ruleValue(s, "id-1", "was described", "active", true)

	got, err := core.Propose(t.Context(), s, config, prior)
	if err != nil {
		t.Fatal(err)
	}
	want := ruleValue(s, "id-1", "described", "passive", false)
	if !got.Equal(want) {
		t.Errorf("got %v", got)
	}
}

func TestProposeMakesAComputedValueOfANewRuleUnknown(t *testing.T) {
	s := proposeSchema()
	config := ruleValue(s, nil, nil, nil, nil)

	got, err := core.Propose(t.Context(), s, config, tftypes.Value{})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]tftypes.Value
	if err := got.As(&fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"id", "mode", "tracking"} {
		if fields[name].IsKnown() {
			t.Errorf("%s must be unknown for a new rule: %v", name, fields[name])
		}
	}
	if !fields["description"].IsNull() || !fields["name"].IsKnown() {
		t.Errorf("what is not computed is the configuration's: %v", fields)
	}
}
