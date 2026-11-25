// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared/ruletest"
)

// fakeServer answers like staging (captured in the plan's "Server gaps"). A dry run repeats the
// request's applications, scope and authenticationState, renders access with mfaRequired, returns a
// fixed resolved tracking, and keeps of dataControls only resolvedControls. A GET returns the stored rule.
type fakeServer struct {
	*ruletest.Server
}

func newFakeServer(t *testing.T, resolvedControls map[string]any, stored string) *fakeServer {
	t.Helper()
	return &fakeServer{ruletest.New(t, stored, func(request map[string]any) map[string]any {
		access, _ := request["access"].(map[string]any)
		if _, ok := access["mfaRequired"]; !ok && access != nil {
			access["mfaRequired"] = false
		}

		// The server defaults shouldLogQueryParams to true and keeps a value the request sets.
		shouldLogQueryParams := any(true)
		if sent, ok := request["tracking"].(map[string]any); ok {
			if v, ok := sent["shouldLogQueryParams"]; ok {
				shouldLogQueryParams = v
			}
		}

		resolved := map[string]any{
			"name":         request["name"],
			"mode":         request["mode"],
			"description":  "",
			"applications": request["applications"],
			"access":       access,
			"tracking":     map[string]any{"logLevel": "on", "shouldLogQueryParams": shouldLogQueryParams},
		}
		for _, echoed := range []string{"scope", "authenticationState"} {
			if v, ok := request[echoed]; ok {
				resolved[echoed] = v
			}
		}
		if resolvedControls != nil {
			resolved["dataControls"] = resolvedControls
		}
		return resolved
	})}
}

func (f *fakeServer) resource() *Resource {
	return &Resource{client: API{http: f.APIClient()}}
}

func modifyPlanOnCreate(t *testing.T, server *fakeServer, config gen.AccessAndDataRuleModel) (tftypes.Value, resource.ModifyPlanResponse) {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)

	configRaw := testkit.RawFrom(t, s, config)
	plan := testkit.ProposedPlan(t, s, configRaw)

	req := resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: plan},
		State:  tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)},
	}
	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: plan}}
	server.resource().ModifyPlan(ctx, req, &resp)
	return resp.Plan.Raw, resp
}

func minimalParts() planParts {
	return planParts{
		applications: &ApplicationsAPI{
			Saas: &SaasAPI{AccessMode: "specific", Specific: &SaasSpecificAPI{Urls: UrlPatterns{"*://example.com/*"}}},
		},
		access:   &Access{Action: "allow"},
		tracking: &Tracking{LogLevel: "on"},
	}
}

func TestModifyPlanDryRunResolvesWhatTheServerResolves(t *testing.T) {
	t.Parallel()

	plan, resp := modifyPlanOnCreate(t, newFakeServer(t, nil, ""), planFor(t, minimalParts()))

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	queryParams := testkit.At(t, plan, "tracking", "should_log_query_params")
	if !queryParams.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("tracking.should_log_query_params = %v, want the resolved true", queryParams)
	}
	if testkit.At(t, plan, "id").IsKnown() {
		t.Error("id of a new rule must stay unknown: the dry run only returns a placeholder")
	}
}

// The dry run echoes applications and scope; the gap methods in resolved.go give the plan the values
// a GET will report, so nothing there is left unknown or contradicted by the apply.
func TestModifyPlanDryRunMapsTheEchoedSections(t *testing.T) {
	t.Parallel()

	plan, resp := modifyPlanOnCreate(t, newFakeServer(t, nil, ""), planFor(t, minimalParts()))

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	webClassifications := testkit.At(t, plan, "applications", "saas", "specific", "web_classifications")
	if !webClassifications.IsKnown() || !webClassifications.IsNull() {
		t.Errorf("web_classifications = %v, want a known null: the set is unset", webClassifications)
	}
	if mode := testkit.At(t, plan, "applications", "private", "access_mode"); !mode.Equal(tftypes.NewValue(tftypes.String, "none")) {
		t.Errorf("applications.private.access_mode = %v, want none for an omitted segment", mode)
	}
	if isAny := testkit.At(t, plan, "scope", "users", "is_any"); !isAny.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("scope.users.is_any = %v, want true for an omitted scope", isAny)
	}
}

// Removing a line from the configuration hands the value back to the server: Terraform proposes the
// prior value for it, and the dry run, built from the configuration, resolves the server default.
func TestModifyPlanDryRunResetsAValueRemovedFromTheConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)

	explicitFalse := false
	before := minimalParts()
	before.tracking = &Tracking{LogLevel: "on", ShouldLogQueryParams: &explicitFalse}
	prior := planFor(t, before)
	prior.Id = types.StringValue("0RL01")
	priorRaw := testkit.RawFrom(t, s, prior)

	configRaw := testkit.RawFrom(t, s, planFor(t, minimalParts()))
	plan := testkit.ProposedUpdatePlan(t, s, configRaw, priorRaw)
	if got := testkit.At(t, plan, "tracking", "should_log_query_params"); !got.Equal(tftypes.NewValue(tftypes.Bool, false)) {
		t.Fatalf("proposed should_log_query_params = %v, want the prior false: the test setup is wrong", got)
	}

	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: plan}}
	newFakeServer(t, nil, "").resource().ModifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: plan},
		State:  tfsdk.State{Schema: s, Raw: priorRaw},
	}, &resp)

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if got := testkit.At(t, resp.Plan.Raw, "tracking", "should_log_query_params"); !got.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("tracking.should_log_query_params = %v, want the server default true after the line was removed", got)
	}
}

func TestModifyPlanDryRunKeepsAConfiguredValueTheServerDrops(t *testing.T) {
	t.Parallel()

	parts := minimalParts()
	block := "block"
	parts.dataControls = &DataControls{Clipboard: &ClipboardControl{
		DataIn:  &ClipboardControlOptions{Active: true, Action: &block},
		DataOut: &ClipboardControlOptions{Active: false},
	}}
	server := newFakeServer(t, map[string]any{
		"clipboard": map[string]any{"dataIn": map[string]any{"active": true, "action": "block"}},
	}, "")

	plan, resp := modifyPlanOnCreate(t, server, planFor(t, parts))

	if resp.Diagnostics.HasError() {
		t.Fatalf("a configured default the server omits must be accepted, got %v", resp.Diagnostics)
	}
	if active := testkit.At(t, plan, "data_controls", "clipboard", "data_out", "active"); !active.Equal(tftypes.NewValue(tftypes.Bool, false)) {
		t.Errorf("data_out.active = %v, want the configured false", active)
	}
	if action := testkit.At(t, plan, "data_controls", "clipboard", "data_out", "action"); !action.IsKnown() || !action.IsNull() {
		t.Errorf("data_out.action = %v, want null: the server stores nothing for data_out", action)
	}
}

func TestModifyPlanDryRunReducesPreloginAccess(t *testing.T) {
	t.Parallel()

	config := planFor(t, minimalParts())
	config.AuthenticationState = types.StringValue("unauthenticated")

	plan, resp := modifyPlanOnCreate(t, newFakeServer(t, nil, ""), config)

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if mfa := testkit.At(t, plan, "access", "mfa_required"); !mfa.IsKnown() || !mfa.IsNull() {
		t.Errorf("access.mfa_required = %v, want null: GET reports only the action of a pre-login rule", mfa)
	}
}

// A dry run that could not run warns and leaves the plan as Terraform proposed it.
func TestModifyPlanContinuesWithAWarningWhenTheDryRunCannotRun(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status int // 0: the connection is refused
	}{
		{"server error", http.StatusInternalServerError},
		{"bad gateway", http.StatusBadGateway},
		{"unauthorized", http.StatusUnauthorized},
		{"forbidden", http.StatusForbidden},
		{"throttled", http.StatusTooManyRequests},
		{"connection refused", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			s := Schema(ctx)

			server := newFakeServer(t, nil, "")
			server.DryRunStatus, server.DryRunBody = tc.status, "unavailable"
			if tc.status == 0 {
				server.Close()
			}
			config := planFor(t, minimalParts())

			plan, resp := modifyPlanOnCreate(t, server, config)

			if resp.Diagnostics.HasError() {
				t.Fatalf("a dry run that could not run must not fail the plan, got %v", resp.Diagnostics)
			}
			if resp.Diagnostics.WarningsCount() != 1 {
				t.Errorf("warnings = %v, want exactly one", resp.Diagnostics.Warnings())
			}
			proposed := testkit.ProposedPlan(t, s, testkit.RawFrom(t, s, config))
			if !plan.Equal(proposed) {
				t.Error("the plan must stay as Terraform proposed it when the dry run could not run")
			}
			if testkit.At(t, plan, "tracking", "should_log_query_params").IsKnown() {
				t.Error("tracking.should_log_query_params must stay unknown until apply")
			}
		})
	}
}

// The same on an update, where the proposed plan carries prior state.
func TestModifyPlanContinuesWithAWarningWhenTheDryRunOfAnUpdateCannotRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)

	prior := planFor(t, minimalParts())
	prior.Id = types.StringValue("0RL01")
	priorRaw := testkit.RawFrom(t, s, prior)
	configRaw := testkit.RawFrom(t, s, planFor(t, minimalParts()))
	plan := testkit.ProposedUpdatePlan(t, s, configRaw, priorRaw)

	server := newFakeServer(t, nil, "")
	server.DryRunStatus, server.DryRunBody = http.StatusServiceUnavailable, "unavailable"
	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: plan}}
	server.resource().ModifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: plan},
		State:  tfsdk.State{Schema: s, Raw: priorRaw},
	}, &resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("a dry run that could not run must not fail the plan, got %v", resp.Diagnostics)
	}
	if resp.Diagnostics.WarningsCount() != 1 {
		t.Errorf("warnings = %v, want exactly one", resp.Diagnostics.Warnings())
	}
	if !resp.Plan.Raw.Equal(plan) {
		t.Error("the plan must stay as Terraform proposed it when the dry run could not run")
	}
}

// A rule the server rejects fails the plan with the server's message.
func TestModifyPlanFailsWhenTheServerRejectsTheRule(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusBadRequest, http.StatusUnprocessableEntity} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()

			server := newFakeServer(t, nil, "")
			server.DryRunStatus = status
			server.DryRunBody = "at least one of dataIn.active or dataOut.active must be true"

			_, resp := modifyPlanOnCreate(t, server, planFor(t, minimalParts()))

			if !resp.Diagnostics.HasError() {
				t.Fatal("a rule the server rejects must fail the plan")
			}
			if !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), server.DryRunBody) {
				t.Errorf("error = %q, want the server's message", resp.Diagnostics.Errors()[0].Detail())
			}
			if resp.Diagnostics.WarningsCount() != 0 {
				t.Errorf("warnings = %v, want none", resp.Diagnostics.Warnings())
			}
		})
	}
}

func TestModifyPlanSkipsTheDryRunWhileTheConfigIsUnknown(t *testing.T) {
	t.Parallel()

	server := newFakeServer(t, nil, "")
	config := planFor(t, minimalParts())
	config.Name = types.StringUnknown()

	plan, resp := modifyPlanOnCreate(t, server, config)

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if n := server.DryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none: an unknown configuration cannot be sent", n)
	}
	if testkit.At(t, plan, "tracking", "should_log_query_params").IsKnown() {
		t.Error("computed values must stay unknown, or Terraform's second plan during apply would contradict them")
	}
}

// A rule deleted outside Terraform, planned without a refresh (terraform plan -refresh=false): the
// dry-run PUT answers 404. That is not a plan error; the plan is left as Terraform proposed it.
func TestModifyPlanLeavesThePlanAloneWhenTheRuleIsGone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)

	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(gone.Close)
	r := &Resource{client: API{http: client.New(gone.URL, "token")}}

	config := planFor(t, minimalParts())
	configRaw := testkit.RawFrom(t, s, config)
	prior := config
	prior.Id = types.StringValue("0RL01")
	priorRaw := testkit.RawFrom(t, s, prior)
	plan := testkit.ProposedPlan(t, s, configRaw)

	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: plan}}
	r.ModifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: plan},
		State:  tfsdk.State{Schema: s, Raw: priorRaw},
	}, &resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("want no error for a rule that is gone, got %v", resp.Diagnostics)
	}
	if !resp.Plan.Raw.Equal(plan) {
		t.Error("want the proposed plan unchanged")
	}
}
