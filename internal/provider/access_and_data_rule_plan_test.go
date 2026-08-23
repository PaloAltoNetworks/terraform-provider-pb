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

func TestAccessDataPathIsPinned(t *testing.T) {
	t.Parallel()

	pinned := map[string]bool{
		"access":               true,
		"applications":         true,
		"tracking":             true,
		"data_controls":        true,
		"login_controls":       true,
		"scope":                true,
		"authentication_state": true,
		"section":              true,
		"control_set":          true,
		// Recomputed on every reorder, so explicitly not pinned.
		"priority":    false,
		"id":          false,
		"name":        false,
		"positioning": false,
	}

	for attr, want := range pinned {
		p := tftypes.NewAttributePath().WithAttributeName(attr)
		if got := accessDataPathIsPinned(p); got != want {
			t.Errorf("accessDataPathIsPinned(%q) = %v, want %v", attr, got, want)
		}
		// A nested path inherits its root's verdict.
		nested := p.WithAttributeName("child")
		if got := accessDataPathIsPinned(nested); got != want {
			t.Errorf("accessDataPathIsPinned(%q.child) = %v, want %v", attr, got, want)
		}
	}

	if accessDataPathIsPinned(tftypes.NewAttributePath()) {
		t.Error("the empty path must not be pinned")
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
