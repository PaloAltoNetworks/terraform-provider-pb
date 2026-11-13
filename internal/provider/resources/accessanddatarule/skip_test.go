// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// configBody is the request the configuration asks for, which is what an apply records.
func configBody(t *testing.T, config gen.AccessAndDataRuleModel) Body {
	t.Helper()
	var diags diag.Diagnostics
	body := BodyFromPlan(context.Background(), config, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return body
}

// planUpdate runs ModifyPlan the way Terraform does for a rule that exists: the proposed plan is the
// configuration, with each Computed value the configuration leaves out taken from the state.
func planUpdate(t *testing.T, server *fakeServer, configRaw, stateRaw tftypes.Value, private core.PrivateGetter) (proposed tftypes.Value, resp resource.ModifyPlanResponse) {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)

	proposed = proposedUpdatePlan(t, s, configRaw, stateRaw)
	resp = resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: proposed}}
	server.resource().modifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: proposed},
		State:  tfsdk.State{Schema: s, Raw: stateRaw},
	}, &resp, private)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	return proposed, resp
}

// An unchanged rule: the configuration asks for what the last apply wrote, and the proposed plan is
// the state, so the dry run could only repeat itself.
func TestModifyPlanSkipsTheDryRunForAnUnchangedRule(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)
	config := planFor(t, minimalParts())
	server := newFakeServer(t, nil, storedRule(""))
	stateRaw := rawFrom(t, s, priorState(t, storedRule(""), nil))
	private := fakePrivate{}
	private.record(core.AppliedConfigKey, configBody(t, config))

	proposed, resp := planUpdate(t, server, rawFrom(t, s, config), stateRaw, private)

	if !proposed.Equal(stateRaw) {
		t.Fatal("test setup: the proposed plan should equal the state")
	}
	assertDryRuns(t, server, 0)
	if !resp.Plan.Raw.Equal(proposed) {
		t.Error("want the plan left as Terraform proposed it")
	}
}

func TestModifyPlanDryRunsWhenThereIsNoRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)
	server := newFakeServer(t, nil, storedRule(""))
	stateRaw := rawFrom(t, s, priorState(t, storedRule(""), nil))

	planUpdate(t, server, rawFrom(t, s, planFor(t, minimalParts())), stateRaw, fakePrivate{})

	assertDryRuns(t, server, 1)
}

func TestModifyPlanDryRunsWhenTheConfigurationChanged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)
	server := newFakeServer(t, nil, storedRule(""))
	stateRaw := rawFrom(t, s, priorState(t, storedRule(""), nil))
	private := fakePrivate{}
	private.record(core.AppliedConfigKey, Body{Name: "what the last apply wrote"})

	planUpdate(t, server, rawFrom(t, s, planFor(t, minimalParts())), stateRaw, private)

	assertDryRuns(t, server, 1)
}

// Removing a line leaves the plan equal to the state, because Terraform proposes the prior value for
// a value the configuration no longer sets. Only the request tells that the user now wants the
// server's default, so a skip that looked at the plan alone would keep the old value for good.
func TestModifyPlanDryRunsWhenALineWasRemoved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)

	explicitFalse := false
	before := minimalParts()
	before.tracking = &Tracking{LogLevel: "on", ShouldLogQueryParams: &explicitFalse}
	prior := planFor(t, before)
	prior.Id = types.StringValue("0RL01")
	stateRaw := rawFrom(t, s, prior)
	private := fakePrivate{}
	private.record(core.AppliedConfigKey, configBody(t, planFor(t, before)))
	server := newFakeServer(t, nil, "")

	proposed, resp := planUpdate(t, server, rawFrom(t, s, planFor(t, minimalParts())), stateRaw, private)

	if !proposed.Equal(stateRaw) {
		t.Fatal("test setup: removing the line should leave the proposed plan equal to the state")
	}
	assertDryRuns(t, server, 1)
	if got := at(t, resp.Plan.Raw, "tracking", "should_log_query_params"); !got.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("tracking.should_log_query_params = %v, want the server default true", got)
	}
}

// A configured value that changed outside Terraform makes the proposed plan differ from the state,
// and so does a plan made without a refresh. Either way the record alone is not enough.
func TestModifyPlanDryRunsWhenThePlanDiffersFromTheState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)
	config := planFor(t, minimalParts())
	logLevelOff := strings.Replace(storedRule(""), `"tracking":{"logLevel":"on","shouldLogQueryParams":true}`,
		`"tracking":{"logLevel":"off","sessionRecording":false}`, 1)
	server := newFakeServer(t, nil, logLevelOff)
	stateRaw := rawFrom(t, s, priorState(t, logLevelOff, nil))
	private := fakePrivate{}
	private.record(core.AppliedConfigKey, configBody(t, config))

	proposed, _ := planUpdate(t, server, rawFrom(t, s, config), stateRaw, private)

	if proposed.Equal(stateRaw) {
		t.Fatal("test setup: the configured log level should make the plan differ from the state")
	}
	assertDryRuns(t, server, 1)
}

func TestModifyPlanDryRunsACreateWhateverIsRecorded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)
	config := planFor(t, minimalParts())
	server := newFakeServer(t, nil, "")
	private := fakePrivate{}
	private.record(core.AppliedConfigKey, configBody(t, config))
	configRaw := rawFrom(t, s, config)
	proposed := proposedPlan(t, s, configRaw)

	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: proposed}}
	server.resource().modifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: proposed},
		State:  tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)},
	}, &resp, private)

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	assertDryRuns(t, server, 1)
}

// The case the records exist for. Someone changes a value the configuration leaves out: the refresh
// puts the new value in state, and the proposed plan keeps it, so the plan equals the state and the
// request is the one the last apply wrote. Only the refresh knows, and it tells the plan by
// forgetting the record. Terraform keeps the private state between the two within one run.
func TestModifyPlanResetsAnUnconfiguredValueChangedOutsideTerraform(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)
	config := planFor(t, minimalParts())
	configRaw := rawFrom(t, s, config)
	undrifted := storedRule("")
	drifted := strings.Replace(undrifted, `"shouldLogQueryParams":true`, `"shouldLogQueryParams":false`, 1)
	server := newFakeServer(t, nil, drifted)
	private := fakePrivate{}
	private.record(core.AppliedConfigKey, configBody(t, config))
	private.record(core.AppliedReadKey, responseOf(t, undrifted).fingerprint())

	refreshed := refreshWith(t, server, priorState(t, undrifted, nil), private)
	assertDryRuns(t, server, 1)
	if got := at(t, refreshed, "tracking", "should_log_query_params"); !got.Equal(tftypes.NewValue(tftypes.Bool, false)) {
		t.Fatalf("test setup: the refresh should take the changed value, got %v", got)
	}

	proposed, resp := planUpdate(t, server, configRaw, refreshed, private)

	if !proposed.Equal(refreshed) {
		t.Fatal("test setup: the proposed plan should keep the changed value and equal the state")
	}
	assertDryRuns(t, server, 2)
	if got := at(t, resp.Plan.Raw, "tracking", "should_log_query_params"); !got.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("tracking.should_log_query_params = %v, want the server default true: the plan must reset the change", got)
	}
}
