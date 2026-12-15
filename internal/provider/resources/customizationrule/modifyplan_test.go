// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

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
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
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
// deploymentUpgrade and homePage values left out, drops a color under userChoice, and resolves an
// absent scope to any.
func newFakeServer(t *testing.T, stored string) *ruletest.Server {
	t.Helper()
	return ruletest.New(t, stored, func(request map[string]any) map[string]any {
		description := request["description"]
		if description == nil {
			description = ""
		}
		controls, _ := request["controls"].(map[string]any)
		if upgrade, ok := controls["deploymentUpgrade"].(map[string]any); ok && upgrade["mode"] == "default" {
			if _, set := upgrade["gracePeriodHours"]; !set {
				upgrade["gracePeriodHours"] = 4
			}
		}
		if home, ok := controls["homePage"].(map[string]any); ok {
			for _, field := range []string{"recommended", "showHomePageButton"} {
				if _, set := home[field]; !set {
					home[field] = false
				}
			}
		}
		if theme, ok := controls["themeColor"].(map[string]any); ok && theme["mode"] == "userChoice" {
			controls["themeColor"] = map[string]any{"mode": "userChoice"}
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

func fatalOn(t *testing.T, diags diag.Diagnostics) {
	t.Helper()
	if diags.HasError() {
		t.Fatalf("diagnostics: %v", diags.Errors())
	}
}

// configFor builds a configuration model with the given controls. A gen.CustomizationRuleModel cannot
// be a struct literal: the unexported state field would read as null.
func configFor(t *testing.T, controls *Controls) gen.CustomizationRuleModel {
	t.Helper()
	var diags diag.Diagnostics
	m := gen.CustomizationRuleModel{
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

func defaultUpgradeOnly() *Controls {
	return &Controls{DeploymentUpgrade: &DeploymentUpgradeControl{Mode: "default"}}
}

func modifyPlanOnCreate(t *testing.T, server *ruletest.Server, config gen.CustomizationRuleModel) (tftypes.Value, resource.ModifyPlanResponse) {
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
func modifyPlanOnUpdate(t *testing.T, server *ruletest.Server, config, prior gen.CustomizationRuleModel) (tftypes.Value, tftypes.Value, resource.ModifyPlanResponse) {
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

	controls := defaultUpgradeOnly()
	controls.HomePage = &HomePageControl{Mode: "default"}
	plan, resp := modifyPlanOnCreate(t, newFakeServer(t, ""), configFor(t, controls))

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if got := testkit.At(t, plan, "controls", "deployment_upgrade", "grace_period_hours"); !got.Equal(tftypes.NewValue(tftypes.Number, 4)) {
		t.Errorf("deployment_upgrade.grace_period_hours = %v, want the resolved 4", got)
	}
	if got := testkit.At(t, plan, "controls", "home_page", "show_home_page_button"); !got.Equal(tftypes.NewValue(tftypes.Bool, false)) {
		t.Errorf("home_page.show_home_page_button = %v, want the resolved false", got)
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

	eight := int64(8)
	prior := configFor(t, &Controls{DeploymentUpgrade: &DeploymentUpgradeControl{Mode: "default", GracePeriodHours: &eight}})
	prior.Id = types.StringValue("0RL01")
	config := configFor(t, defaultUpgradeOnly())

	plan, proposed, resp := modifyPlanOnUpdate(t, newFakeServer(t, ""), config, prior)

	at := []string{"controls", "deployment_upgrade", "grace_period_hours"}
	if got := testkit.At(t, proposed, at...); !got.Equal(tftypes.NewValue(tftypes.Number, 8)) {
		t.Fatalf("proposed grace_period_hours = %v, want the prior value: the test setup is wrong", got)
	}
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if got := testkit.At(t, plan, at...); !got.Equal(tftypes.NewValue(tftypes.Number, 4)) {
		t.Errorf("grace_period_hours = %v, want the server default 4 after the line was removed", got)
	}
}

// A value removed from inside a control resets too: the customization PUT replaces the whole control
// (measured on staging, resolved_test.go), so the dry run resolves what the server stores without it.
func TestModifyPlanDryRunResetsANestedValueRemovedFromTheConfig(t *testing.T) {
	t.Parallel()

	gracePeriodHours := int64(3)
	prior := configFor(t, &Controls{DeploymentUpgrade: &DeploymentUpgradeControl{Mode: "lts", GracePeriodHours: &gracePeriodHours}})
	prior.Id = types.StringValue("0RL01")
	config := configFor(t, &Controls{DeploymentUpgrade: &DeploymentUpgradeControl{Mode: "lts"}})

	plan, proposed, resp := modifyPlanOnUpdate(t, newFakeServer(t, ""), config, prior)

	if got := testkit.At(t, proposed, "controls", "deployment_upgrade", "grace_period_hours"); !got.Equal(tftypes.NewValue(tftypes.Number, 3)) {
		t.Fatalf("proposed grace_period_hours = %v, want the prior value: the test setup is wrong", got)
	}
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if got := testkit.At(t, plan, "controls", "deployment_upgrade", "grace_period_hours"); !got.IsKnown() || !got.IsNull() {
		t.Errorf("deployment_upgrade.grace_period_hours = %v, want null after the line was removed", got)
	}
}

// A configured value the server drops stays as written. Here it is theme_color.color under userChoice,
// standing for any value the server accepts and does not store.
func TestModifyPlanDryRunKeepsAConfiguredValueTheServerDrops(t *testing.T) {
	t.Parallel()

	color := "#102A43"
	config := configFor(t, &Controls{ThemeColor: &ColorControl{Mode: "userChoice", Color: &color}})

	plan, resp := modifyPlanOnCreate(t, newFakeServer(t, ""), config)

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if got := testkit.At(t, plan, "controls", "theme_color", "color"); !got.Equal(tftypes.NewValue(tftypes.String, color)) {
		t.Errorf("theme_color.color = %v, want the configured %s", got, color)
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
			config := configFor(t, defaultUpgradeOnly())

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
	server.DryRunBody = `{"error":{"code":"VALIDATION_ERROR","message":"homePage: customUrl required when mode is customUrl"}}`

	_, resp := modifyPlanOnCreate(t, server, configFor(t, &Controls{HomePage: &HomePageControl{Mode: "customUrl"}}))

	if !resp.Diagnostics.HasError() {
		t.Fatal("a rule the server rejects must fail the plan")
	}
	if detail := resp.Diagnostics.Errors()[0].Detail(); !strings.Contains(detail, "customUrl required when mode is customUrl") {
		t.Errorf("error = %q, want the server's message", detail)
	}
	if resp.Diagnostics.WarningsCount() != 0 {
		t.Errorf("warnings = %v, want none", resp.Diagnostics.Warnings())
	}
}

func TestModifyPlanSkipsTheDryRunWhileTheConfigIsUnknown(t *testing.T) {
	t.Parallel()

	server := newFakeServer(t, "")
	config := configFor(t, defaultUpgradeOnly())
	config.Name = types.StringUnknown()

	plan, resp := modifyPlanOnCreate(t, server, config)

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if n := server.DryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none: an unknown configuration cannot be sent", n)
	}
	if testkit.At(t, plan, "controls", "deployment_upgrade", "grace_period_hours").IsKnown() {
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

	config := configFor(t, defaultUpgradeOnly())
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
