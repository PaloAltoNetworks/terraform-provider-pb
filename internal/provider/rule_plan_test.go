// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"math/big"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// planTestSchema mirrors the shape used by the raw values below: one pinned
// subtree (tracking) and two attributes the server recomputes.
func planTestSchema() schema.Schema {
	return schema.Schema{
		Attributes: map[string]schema.Attribute{
			"priority": schema.Int64Attribute{Computed: true},
			"tracking": schema.SingleNestedAttribute{
				Optional: true,
				Computed: true,
				Attributes: map[string]schema.Attribute{
					"log_level":               schema.StringAttribute{Optional: true, Computed: true},
					"should_log_query_params": schema.BoolAttribute{Optional: true, Computed: true},
				},
			},
		},
	}
}

var planTestType = tftypes.Object{
	AttributeTypes: map[string]tftypes.Type{
		"priority": tftypes.Number,
		"tracking": tftypes.Object{
			AttributeTypes: map[string]tftypes.Type{
				"log_level":               tftypes.String,
				"should_log_query_params": tftypes.Bool,
			},
		},
	},
}

func planTestValue(priority, logLevel, queryParams tftypes.Value) tftypes.Value {
	return tftypes.NewValue(planTestType, map[string]tftypes.Value{
		"priority": priority,
		"tracking": tftypes.NewValue(planTestType.AttributeTypes["tracking"], map[string]tftypes.Value{
			"log_level":               logLevel,
			"should_log_query_params": queryParams,
		}),
	})
}

func TestAccessDataModifyPlanPinsControlsButNotPriority(t *testing.T) {
	t.Parallel()

	unknownNumber := tftypes.NewValue(tftypes.Number, tftypes.UnknownValue)
	unknownBool := tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue)

	// Prior state holds real values for both. The plan has both unknown: priority
	// because the server reassigns it, should_log_query_params because the GET
	// omitted it and the attribute is Optional+Computed with a null config.
	state := planTestValue(
		tftypes.NewValue(tftypes.Number, big.NewFloat(7)),
		tftypes.NewValue(tftypes.String, "on"),
		tftypes.NewValue(tftypes.Bool, true),
	)
	plan := planTestValue(unknownNumber, tftypes.NewValue(tftypes.String, "on"), unknownBool)

	s := planTestSchema()
	req := resource.ModifyPlanRequest{
		State: tfsdk.State{Raw: state, Schema: s},
		Plan:  tfsdk.Plan{Raw: plan, Schema: s},
	}
	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Raw: plan, Schema: s}}

	r := &accessDataRuleResource{}
	r.ModifyPlan(context.Background(), req, &resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
	}

	var got map[string]tftypes.Value
	if err := resp.Plan.Raw.As(&got); err != nil {
		t.Fatalf("decoding modified plan: %s", err)
	}

	// priority stays unknown: the server recomputes it whenever the rule moves, and
	// a pinned stale value fails the apply with "inconsistent result after apply".
	if got["priority"].IsKnown() {
		t.Errorf("priority was pinned to prior state; it must stay unknown, got %s", got["priority"])
	}

	var tracking map[string]tftypes.Value
	if err := got["tracking"].As(&tracking); err != nil {
		t.Fatalf("decoding tracking: %s", err)
	}

	// The pinned subtree takes its prior value, so the plan settles.
	if !tracking["should_log_query_params"].IsKnown() {
		t.Fatal("tracking.should_log_query_params stayed unknown; it should be pinned to prior state")
	}
	var queryParams bool
	if err := tracking["should_log_query_params"].As(&queryParams); err != nil {
		t.Fatalf("decoding should_log_query_params: %s", err)
	}
	if !queryParams {
		t.Error("tracking.should_log_query_params = false, want the prior value true")
	}
}

func TestAccessDataModifyPlanKeepsConfiguredChanges(t *testing.T) {
	t.Parallel()

	s := planTestSchema()
	state := planTestValue(
		tftypes.NewValue(tftypes.Number, big.NewFloat(7)),
		tftypes.NewValue(tftypes.String, "on"),
		tftypes.NewValue(tftypes.Bool, true),
	)
	// The practitioner changed log_level, so it is known in the plan and must
	// survive: pinning only ever replaces unknowns.
	plan := planTestValue(
		tftypes.NewValue(tftypes.Number, big.NewFloat(7)),
		tftypes.NewValue(tftypes.String, "enhanced"),
		tftypes.NewValue(tftypes.Bool, true),
	)

	req := resource.ModifyPlanRequest{
		State: tfsdk.State{Raw: state, Schema: s},
		Plan:  tfsdk.Plan{Raw: plan, Schema: s},
	}
	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Raw: plan, Schema: s}}

	r := &accessDataRuleResource{}
	r.ModifyPlan(context.Background(), req, &resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
	}
	if !resp.Plan.Raw.Equal(plan) {
		t.Errorf("plan was modified but held no unknowns:\n got %s\nwant %s", resp.Plan.Raw, plan)
	}
}

func TestAccessDataModifyPlanSkipsCreateAndDestroy(t *testing.T) {
	t.Parallel()

	s := planTestSchema()
	plan := planTestValue(
		tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
		tftypes.NewValue(tftypes.String, "on"),
		tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
	)
	nullValue := tftypes.NewValue(planTestType, nil)
	r := &accessDataRuleResource{}

	// Create: no prior state to pin to, so the plan is returned untouched.
	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Raw: plan, Schema: s}}
	r.ModifyPlan(context.Background(), resource.ModifyPlanRequest{
		State: tfsdk.State{Raw: nullValue, Schema: s},
		Plan:  tfsdk.Plan{Raw: plan, Schema: s},
	}, &resp)
	if !resp.Plan.Raw.Equal(plan) {
		t.Error("create plan was modified; there is no prior state to pin to")
	}

	// Destroy: a null plan must stay null, or Terraform reads it as an update.
	resp = resource.ModifyPlanResponse{Plan: tfsdk.Plan{Raw: nullValue, Schema: s}}
	r.ModifyPlan(context.Background(), resource.ModifyPlanRequest{
		State: tfsdk.State{Raw: plan, Schema: s},
		Plan:  tfsdk.Plan{Raw: nullValue, Schema: s},
	}, &resp)
	if !resp.Plan.Raw.IsNull() {
		t.Error("destroy plan was modified; it must stay null")
	}
}

// Every rule and section family pins its own subtrees, and all of them leave the
// server-recomputed and identity attributes alone.
func TestPinnedSubtreeSets(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		pinned map[string]bool
		want   []string
	}{
		"access_and_data": {accessDataPinnedSubtrees, []string{
			"access", "applications", "tracking", "data_controls",
			"login_controls", "scope", "authentication_state", "section", "control_set"}},
		// The other families pin nothing: positioning and priority are handled by
		// pinUnknownsToPriorState, and pinning their control trees would stop a
		// control being removed from configuration.
		"security":      {securityRulePinnedSubtrees, nil},
		"customization": {customizationRulePinnedSubtrees, nil},
		"sign_in":       {signInRulePinnedSubtrees, nil},
		"section":       {sectionPinnedSubtrees, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, attr := range tc.want {
				if !tc.pinned[attr] {
					t.Errorf("%q should be pinned", attr)
				}
			}
			if len(tc.pinned) != len(tc.want) {
				t.Errorf("set has %d entries, want %d: %v", len(tc.pinned), len(tc.want), tc.pinned)
			}
			// positioning and priority are handled by pinUnknownsToPriorState
			// itself; listing them here would pin positioning unconditionally and
			// mask a move.
			for _, attr := range []string{"id", "name", "mode", "description", "positioning", "priority"} {
				if tc.pinned[attr] {
					t.Errorf("%q must not be in the pinned set", attr)
				}
			}
		})
	}
}

func TestPathRoot(t *testing.T) {
	t.Parallel()

	if got := pathRoot(tftypes.NewAttributePath().WithAttributeName("scope")); got != "scope" {
		t.Errorf("pathRoot(scope) = %q, want \"scope\"", got)
	}
	// A nested path reports its root, which is what makes a whole subtree pinned.
	nested := tftypes.NewAttributePath().WithAttributeName("scope").WithAttributeName("users")
	if got := pathRoot(nested); got != "scope" {
		t.Errorf("pathRoot(scope.users) = %q, want \"scope\"", got)
	}
	if got := pathRoot(tftypes.NewAttributePath()); got != "" {
		t.Errorf("pathRoot(empty) = %q, want \"\"", got)
	}
	if got := pathRoot(tftypes.NewAttributePath().WithElementKeyInt(0)); got != "" {
		t.Errorf("pathRoot([0]) = %q, want \"\"", got)
	}
}

// posTestType stands in for a rule that carries positioning. positioning is
// compared for equality only, so a string is enough to drive the branch.
var posTestType = tftypes.Object{
	AttributeTypes: map[string]tftypes.Type{
		"priority":    tftypes.Number,
		"positioning": tftypes.String,
	},
}

func posTestSchema() schema.Schema {
	return schema.Schema{
		Attributes: map[string]schema.Attribute{
			"priority":    schema.Int64Attribute{Computed: true},
			"positioning": schema.StringAttribute{Optional: true},
		},
	}
}

func posTestValue(priority, positioning tftypes.Value) tftypes.Value {
	return tftypes.NewValue(posTestType, map[string]tftypes.Value{
		"priority":    priority,
		"positioning": positioning,
	})
}

// priority is pinned only while the rule stays put. A move is requested through
// positioning, so positioning is the signal for whether the server will reassign.
func TestAccessDataModifyPlanPinsPriorityOnlyWhenNotMoving(t *testing.T) {
	t.Parallel()

	unknownNumber := tftypes.NewValue(tftypes.Number, tftypes.UnknownValue)
	priorPriority := tftypes.NewValue(tftypes.Number, big.NewFloat(7))
	bottom := tftypes.NewValue(tftypes.String, "bottom")
	top := tftypes.NewValue(tftypes.String, "top")

	for _, tc := range []struct {
		name            string
		plannedPosition tftypes.Value
		wantPinned      bool
	}{
		{"staying put", bottom, true},
		{"moving", top, false},
		{"move to an unresolved destination", tftypes.NewValue(tftypes.String, tftypes.UnknownValue), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := posTestSchema()
			state := posTestValue(priorPriority, bottom)
			plan := posTestValue(unknownNumber, tc.plannedPosition)

			resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Raw: plan, Schema: s}}
			(&accessDataRuleResource{}).ModifyPlan(context.Background(), resource.ModifyPlanRequest{
				State: tfsdk.State{Raw: state, Schema: s},
				Plan:  tfsdk.Plan{Raw: plan, Schema: s},
			}, &resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
			}
			var got map[string]tftypes.Value
			if err := resp.Plan.Raw.As(&got); err != nil {
				t.Fatalf("decoding modified plan: %s", err)
			}
			if got["priority"].IsKnown() != tc.wantPinned {
				t.Errorf("priority pinned = %v, want %v (got %s)",
					got["priority"].IsKnown(), tc.wantPinned, got["priority"])
			}
		})
	}
}

// An entity that has never been positioned has a null positioning in both config
// and prior state, so the framework marks it unknown as soon as anything else
// about the entity changes. Left alone that reads as a move and leaves priority
// unknown on every update. It is pinned back to null instead.
//
// The distinguishing case is the one below it: an unknown positioning over a
// non-null prior is a real move whose destination is not resolved yet, and
// pinning priority there would promise a value the server is about to reassign.
func TestModifyPlanPinsPositioningOnlyOverANullPrior(t *testing.T) {
	t.Parallel()

	unknownNumber := tftypes.NewValue(tftypes.Number, tftypes.UnknownValue)
	unknownString := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	priorPriority := tftypes.NewValue(tftypes.Number, big.NewFloat(7))
	nullString := tftypes.NewValue(tftypes.String, nil)
	bottom := tftypes.NewValue(tftypes.String, "bottom")

	for _, tc := range []struct {
		name                string
		priorPositioning    tftypes.Value
		wantPositioningNull bool
		wantPriorityPinned  bool
	}{
		{"never positioned", nullString, true, true},
		{"move to an unresolved destination", bottom, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := posTestSchema()
			state := posTestValue(priorPriority, tc.priorPositioning)
			plan := posTestValue(unknownNumber, unknownString)

			resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Raw: plan, Schema: s}}
			(&securityRuleResource{}).ModifyPlan(context.Background(), resource.ModifyPlanRequest{
				State: tfsdk.State{Raw: state, Schema: s},
				Plan:  tfsdk.Plan{Raw: plan, Schema: s},
			}, &resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
			}
			var got map[string]tftypes.Value
			if err := resp.Plan.Raw.As(&got); err != nil {
				t.Fatalf("decoding modified plan: %s", err)
			}
			if got["positioning"].IsNull() != tc.wantPositioningNull {
				t.Errorf("positioning null = %v, want %v (got %s)",
					got["positioning"].IsNull(), tc.wantPositioningNull, got["positioning"])
			}
			if got["priority"].IsKnown() != tc.wantPriorityPinned {
				t.Errorf("priority pinned = %v, want %v (got %s)",
					got["priority"].IsKnown(), tc.wantPriorityPinned, got["priority"])
			}
		})
	}
}

// Every family shares one implementation, so the pinning has to hold whichever
// resource it is reached through.
func TestModifyPlanAppliesToEveryRuleAndSection(t *testing.T) {
	t.Parallel()

	unknownNumber := tftypes.NewValue(tftypes.Number, tftypes.UnknownValue)
	priorPriority := tftypes.NewValue(tftypes.Number, big.NewFloat(3))
	bottom := tftypes.NewValue(tftypes.String, "bottom")

	for name, modify := range map[string]func(context.Context, resource.ModifyPlanRequest, *resource.ModifyPlanResponse){
		"access_and_data_rule":    (&accessDataRuleResource{}).ModifyPlan,
		"security_rule":           (&securityRuleResource{}).ModifyPlan,
		"customization_rule":      (&customizationRuleResource{}).ModifyPlan,
		"sign_in_rule":            (&signInRuleResource{}).ModifyPlan,
		"security_section":        (&securitySectionResource{}).ModifyPlan,
		"sign_in_section":         (&signInSectionResource{}).ModifyPlan,
		"customization_section":   (&customizationSectionResource{}).ModifyPlan,
		"access_and_data_section": (&accessAndDataSectionResource{}).ModifyPlan,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := posTestSchema()
			state := posTestValue(priorPriority, bottom)
			plan := posTestValue(unknownNumber, bottom)

			resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Raw: plan, Schema: s}}
			modify(context.Background(), resource.ModifyPlanRequest{
				State: tfsdk.State{Raw: state, Schema: s},
				Plan:  tfsdk.Plan{Raw: plan, Schema: s},
			}, &resp)

			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
			}
			var got map[string]tftypes.Value
			if err := resp.Plan.Raw.As(&got); err != nil {
				t.Fatalf("decoding modified plan: %s", err)
			}
			// Staying put, so priority takes its prior value and the plan settles.
			if !got["priority"].IsKnown() {
				t.Error("priority stayed unknown for an entity that is not moving")
			}
		})
	}
}
