// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared/ruletest"
)

// anyScope is the scope staging resolves for a rule that sends none (resolved_test.go).
func anyScope() map[string]any {
	return map[string]any{
		"users":        map[string]any{"isAny": true, "users": []any{}, "userGroups": []any{}, "excludedUsers": []any{}, "excludedUserGroups": []any{}},
		"deviceGroups": map[string]any{"isAny": true, "deviceGroups": []any{}},
		"publicIps":    map[string]any{"isAny": true, "publicIps": []any{}},
		"privateIps":   map[string]any{"isAny": true, "privateIps": []any{}},
		"locations":    map[string]any{"isAny": true, "locations": []any{}},
	}
}

// newFakeServer answers like staging's POST for the controls these tests use: it fills in the
// sessionRefresh values left out, drops what allowAny discards, and resolves an absent scope to any.
func newFakeServer(t *testing.T, stored string) *ruletest.Server {
	t.Helper()
	return ruletest.New(t, stored, func(request map[string]any) map[string]any {
		description := request["description"]
		if description == nil {
			description = ""
		}
		controls, _ := request["controls"].(map[string]any)
		if refresh, ok := controls["sessionRefresh"].(map[string]any); ok && refresh["action"] == "enable" {
			if _, set := refresh["maxSessionDuration"]; !set {
				refresh["maxSessionDuration"] = "7days"
			}
			if _, set := refresh["onBrowserClosed"]; !set {
				refresh["onBrowserClosed"] = false
			}
		}
		if printers, ok := controls["allowedPrinters"].(map[string]any); ok && printers["action"] == "allowAny" {
			controls["allowedPrinters"] = map[string]any{"action": "allowAny"}
		}
		scope := request["scope"]
		if scope == nil {
			scope = anyScope()
		}
		return map[string]any{
			"name":        request["name"],
			"mode":        request["mode"],
			"description": description,
			"scope":       scope,
			"controls":    controls,
		}
	})
}

func resourceFor(server *ruletest.Server) *Resource {
	return &Resource{client: API{http: server.APIClient()}}
}

// configFor builds a configuration model with the given controls. A gen.SecurityRuleModel cannot be a
// struct literal: the unexported state field would read as null.
func configFor(t *testing.T, controls *Controls) gen.SecurityRuleModel {
	t.Helper()
	var diags diag.Diagnostics
	m := gen.SecurityRuleModel{
		Id:          types.StringNull(),
		Name:        types.StringValue("example"),
		Mode:        types.StringValue("active"),
		Description: types.StringNull(),
		Scope:       gen.NewScopeValueNull(),
		Controls:    controlsState(context.Background(), controls, &diags),
	}
	fatalOn(t, diags)
	return m
}

func sessionRefreshOnly() *Controls {
	return &Controls{SessionRefresh: &SessionRefreshControl{Action: "enable"}}
}

func modifyPlanOnCreate(t *testing.T, server *ruletest.Server, config gen.SecurityRuleModel) (tftypes.Value, resource.ModifyPlanResponse) {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)

	configRaw := testkit.RawFrom(t, s, config)
	plan := testkit.ProposedPlan(t, s, configRaw)

	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: plan}}
	resourceFor(server).ModifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: plan},
		State:  tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)},
	}, &resp)
	return resp.Plan.Raw, resp
}

// modifyPlanOnUpdate plans config against prior the way Terraform proposes it: unset Computed values carry their prior value.
func modifyPlanOnUpdate(t *testing.T, server *ruletest.Server, config, prior gen.SecurityRuleModel) (tftypes.Value, tftypes.Value, resource.ModifyPlanResponse) {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)

	priorRaw := testkit.RawFrom(t, s, prior)
	configRaw := testkit.RawFrom(t, s, config)
	plan := testkit.ProposedUpdatePlan(t, s, configRaw, priorRaw)

	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: plan}}
	resourceFor(server).ModifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: plan},
		State:  tfsdk.State{Schema: s, Raw: priorRaw},
	}, &resp)
	return resp.Plan.Raw, plan, resp
}

func TestModifyPlanDryRunResolvesWhatTheServerResolves(t *testing.T) {
	t.Parallel()

	plan, resp := modifyPlanOnCreate(t, newFakeServer(t, ""), configFor(t, sessionRefreshOnly()))

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if got := testkit.At(t, plan, "controls", "session_refresh", "max_session_duration"); !got.Equal(tftypes.NewValue(tftypes.String, "7days")) {
		t.Errorf("session_refresh.max_session_duration = %v, want the resolved 7days", got)
	}
	if got := testkit.At(t, plan, "controls", "session_refresh", "on_browser_closed"); !got.Equal(tftypes.NewValue(tftypes.Bool, false)) {
		t.Errorf("session_refresh.on_browser_closed = %v, want the resolved false", got)
	}
	if got := testkit.At(t, plan, "scope", "users", "is_any"); !got.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("scope.users.is_any = %v, want true for an omitted scope", got)
	}
	if got := testkit.At(t, plan, "description"); !got.IsKnown() || !got.IsNull() {
		t.Errorf("description = %v, want a known null: the server stores an empty description", got)
	}
	if testkit.At(t, plan, "id").IsKnown() {
		t.Error("id of a new rule must stay unknown: the dry run only returns a placeholder")
	}
}

// Removing a line hands the value back to the server: Terraform proposes the prior value, and the dry
// run, built from the configuration, resolves what the server will store.
func TestModifyPlanDryRunResetsAValueRemovedFromTheConfig(t *testing.T) {
	t.Parallel()

	oneDay := "1day"
	prior := configFor(t, &Controls{SessionRefresh: &SessionRefreshControl{Action: "enable", MaxSessionDuration: &oneDay}})
	prior.Id = types.StringValue("0RL01")
	config := configFor(t, sessionRefreshOnly())

	plan, proposed, resp := modifyPlanOnUpdate(t, newFakeServer(t, ""), config, prior)

	at := []string{"controls", "session_refresh", "max_session_duration"}
	if got := testkit.At(t, proposed, at...); !got.Equal(tftypes.NewValue(tftypes.String, "1day")) {
		t.Fatalf("proposed max_session_duration = %v, want the prior value: the test setup is wrong", got)
	}
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if got := testkit.At(t, plan, at...); !got.Equal(tftypes.NewValue(tftypes.String, "7days")) {
		t.Errorf("max_session_duration = %v, want the server default 7days after the line was removed", got)
	}
}

// A configured value the server drops stays as written. validations.go rejects this configuration
// before planning; here it stands for any value the server accepts and does not store.
func TestModifyPlanDryRunKeepsAConfiguredValueTheServerDrops(t *testing.T) {
	t.Parallel()

	allowSaveAsPDF := true
	config := configFor(t, &Controls{AllowedPrinters: &AllowedPrintersControl{Action: "allowAny", AllowSaveAsPDF: &allowSaveAsPDF}})

	plan, resp := modifyPlanOnCreate(t, newFakeServer(t, ""), config)

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if got := testkit.At(t, plan, "controls", "allowed_printers", "allow_save_as_pdf"); !got.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("allowed_printers.allow_save_as_pdf = %v, want the configured true", got)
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
		{"unauthorized", http.StatusUnauthorized},
		{"throttled", http.StatusTooManyRequests},
		{"connection refused", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := Schema(context.Background())

			server := newFakeServer(t, "")
			server.DryRunStatus, server.DryRunBody = tc.status, "unavailable"
			if tc.status == 0 {
				server.Close()
			}
			config := configFor(t, sessionRefreshOnly())

			plan, resp := modifyPlanOnCreate(t, server, config)

			if resp.Diagnostics.HasError() {
				t.Fatalf("a dry run that could not run must not fail the plan, got %v", resp.Diagnostics)
			}
			if resp.Diagnostics.WarningsCount() != 1 {
				t.Errorf("warnings = %v, want exactly one", resp.Diagnostics.Warnings())
			}
			if !plan.Equal(testkit.ProposedPlan(t, s, testkit.RawFrom(t, s, config))) {
				t.Error("the plan must stay as Terraform proposed it when the dry run could not run")
			}
		})
	}
}

// A rule the server rejects fails the plan with the server's message.
func TestModifyPlanFailsWhenTheServerRejectsTheRule(t *testing.T) {
	t.Parallel()

	server := newFakeServer(t, "")
	server.DryRunStatus = http.StatusBadRequest
	server.DryRunBody = `{"error":{"code":"VALIDATION_ERROR","message":"idleTimeoutMinutes must not be set when action is \"disable\""}}`

	_, resp := modifyPlanOnCreate(t, server, configFor(t, sessionRefreshOnly()))

	if !resp.Diagnostics.HasError() {
		t.Fatal("a rule the server rejects must fail the plan")
	}
	if detail := resp.Diagnostics.Errors()[0].Detail(); !strings.Contains(detail, "idleTimeoutMinutes must not be set") {
		t.Errorf("error = %q, want the server's message", detail)
	}
	if resp.Diagnostics.WarningsCount() != 0 {
		t.Errorf("warnings = %v, want none", resp.Diagnostics.Warnings())
	}
}

func TestModifyPlanSkipsTheDryRunWhileTheConfigIsUnknown(t *testing.T) {
	t.Parallel()

	server := newFakeServer(t, "")
	config := configFor(t, sessionRefreshOnly())
	config.Name = types.StringUnknown()

	plan, resp := modifyPlanOnCreate(t, server, config)

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if n := server.DryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none: an unknown configuration cannot be sent", n)
	}
	if testkit.At(t, plan, "controls", "session_refresh", "max_session_duration").IsKnown() {
		t.Error("computed values must stay unknown, or Terraform's second plan during apply would contradict them")
	}
}

// A rule deleted outside Terraform, planned without a refresh: the dry-run PUT answers 404, and the
// plan is left as Terraform proposed it.
func TestModifyPlanLeavesThePlanAloneWhenTheRuleIsGone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)

	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(gone.Close)
	r := &Resource{client: API{http: client.New(gone.URL, "token")}}

	config := configFor(t, sessionRefreshOnly())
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
