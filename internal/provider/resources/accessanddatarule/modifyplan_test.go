// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// fakeServer answers like staging (captured in the plan's "Server gaps"). A dry run repeats the
// request's applications, scope and authenticationState, renders access with mfaRequired, returns a
// fixed resolved tracking, and keeps of dataControls only resolvedControls. A GET returns stored.
//
// A real write (not a dry run) fails the test, which guards the plan and refresh tests against a
// request they should not make. A test of Create or Update sets acceptWrites; failWrites then makes
// the server answer them with an error.
type fakeServer struct {
	*httptest.Server
	dryRuns          atomic.Int32
	writes           atomic.Int32
	acceptWrites     bool
	failWrites       bool
	failDryRuns      bool
	resolvedControls map[string]any
	stored           string

	mu       sync.Mutex
	requests []capturedRequest
}

// capturedRequest is a write or a dry run the server received.
type capturedRequest struct {
	method, path string
	dryRun       bool
	body         map[string]any
}

// requestsTo returns what the server received with the method, in order.
func (f *fakeServer) requestsTo(method string) []capturedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []capturedRequest
	for _, r := range f.requests {
		if r.method == method {
			out = append(out, r)
		}
	}
	return out
}

func newFakeServer(t *testing.T, resolvedControls map[string]any, stored string) *fakeServer {
	t.Helper()
	f := &fakeServer{resolvedControls: resolvedControls, stored: stored}

	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(f.stored))
			return
		}
		dryRun := r.URL.Query().Get("dryRun") == "true"
		if !dryRun && !f.acceptWrites {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if dryRun {
			f.dryRuns.Add(1)
			if f.failDryRuns {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		} else {
			f.writes.Add(1)
			if f.failWrites {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}

		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decoding the request: %v", err)
		}
		f.mu.Lock()
		f.requests = append(f.requests, capturedRequest{method: r.Method, path: r.URL.Path, dryRun: dryRun, body: request})
		f.mu.Unlock()

		id := any(client.DryRunSentinelID)
		switch {
		case r.Method == http.MethodPut:
			id = r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		case !dryRun:
			id = "0RL01"
		}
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
			"id":           id,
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
		if f.resolvedControls != nil {
			resolved["dataControls"] = f.resolvedControls
		}

		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resolved)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) resource() *Resource {
	return &Resource{client: API{http: client.New(f.URL, "token")}}
}

// isComputedAt reports whether the schema declares the attribute at path as Computed. A path the schema
// does not describe is not Computed.
func isComputedAt(s schema.Schema, path *tftypes.AttributePath) bool {
	attr, err := s.AttributeAtTerraformPath(context.Background(), path)
	return err == nil && attr.IsComputed()
}

// proposedPlan is what Terraform hands ModifyPlan on a create: the configuration, with every Computed
// attribute the configuration left null marked unknown.
func proposedPlan(t *testing.T, s schema.Schema, config tftypes.Value) tftypes.Value {
	t.Helper()

	plan, err := tftypes.Transform(config, func(path *tftypes.AttributePath, value tftypes.Value) (tftypes.Value, error) {
		if len(path.Steps()) == 0 || !value.IsNull() {
			return value, nil
		}
		if !isComputedAt(s, path) {
			return value, nil
		}
		return tftypes.NewValue(value.Type(), tftypes.UnknownValue), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func rawFrom(t *testing.T, s schema.Schema, model gen.AccessAndDataRuleModel) tftypes.Value {
	t.Helper()
	holder := tfsdk.State{Schema: s}
	if diags := holder.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return holder.Raw
}

func modifyPlanOnCreate(t *testing.T, server *fakeServer, config gen.AccessAndDataRuleModel) (tftypes.Value, resource.ModifyPlanResponse) {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)

	configRaw := rawFrom(t, s, config)
	plan := proposedPlan(t, s, configRaw)

	req := resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: plan},
		State:  tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)},
	}
	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: plan}}
	server.resource().modifyPlan(ctx, req, &resp, fakePrivate{})
	return resp.Plan.Raw, resp
}

func at(t *testing.T, root tftypes.Value, steps ...string) tftypes.Value {
	t.Helper()
	path := tftypes.NewAttributePath()
	for _, step := range steps {
		path = path.WithAttributeName(step)
	}
	got, _, err := tftypes.WalkAttributePath(root, path)
	if err != nil {
		t.Fatalf("walking %v: %v", steps, err)
	}
	value, ok := got.(tftypes.Value)
	if !ok {
		t.Fatalf("walking %v: got %T, want a tftypes.Value", steps, got)
	}
	return value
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
	queryParams := at(t, plan, "tracking", "should_log_query_params")
	if !queryParams.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("tracking.should_log_query_params = %v, want the resolved true", queryParams)
	}
	if at(t, plan, "id").IsKnown() {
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
	webClassifications := at(t, plan, "applications", "saas", "specific", "web_classifications")
	if !webClassifications.IsKnown() || webClassifications.IsNull() {
		t.Errorf("web_classifications = %v, want a known empty list", webClassifications)
	}
	if mode := at(t, plan, "applications", "private", "access_mode"); !mode.Equal(tftypes.NewValue(tftypes.String, "none")) {
		t.Errorf("applications.private.access_mode = %v, want none for an omitted segment", mode)
	}
	if isAny := at(t, plan, "scope", "users", "is_any"); !isAny.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("scope.users.is_any = %v, want true for an omitted scope", isAny)
	}
}

// proposedUpdatePlan is what Terraform hands ModifyPlan on an update: the configuration, with every
// Computed attribute the configuration left null carrying its prior-state value.
func proposedUpdatePlan(t *testing.T, s schema.Schema, config, prior tftypes.Value) tftypes.Value {
	t.Helper()

	plan, err := tftypes.Transform(config, func(path *tftypes.AttributePath, value tftypes.Value) (tftypes.Value, error) {
		if len(path.Steps()) == 0 || !value.IsNull() {
			return value, nil
		}
		if !isComputedAt(s, path) {
			return value, nil
		}
		if before, _, err := tftypes.WalkAttributePath(prior, path); err == nil {
			if v, ok := before.(tftypes.Value); ok && v.Type().Equal(value.Type()) {
				return v, nil
			}
		}
		return tftypes.NewValue(value.Type(), tftypes.UnknownValue), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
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
	priorRaw := rawFrom(t, s, prior)

	configRaw := rawFrom(t, s, planFor(t, minimalParts()))
	plan := proposedUpdatePlan(t, s, configRaw, priorRaw)
	if got := at(t, plan, "tracking", "should_log_query_params"); !got.Equal(tftypes.NewValue(tftypes.Bool, false)) {
		t.Fatalf("proposed should_log_query_params = %v, want the prior false: the test setup is wrong", got)
	}

	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: plan}}
	newFakeServer(t, nil, "").resource().modifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: plan},
		State:  tfsdk.State{Schema: s, Raw: priorRaw},
	}, &resp, fakePrivate{})

	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if got := at(t, resp.Plan.Raw, "tracking", "should_log_query_params"); !got.Equal(tftypes.NewValue(tftypes.Bool, true)) {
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
	if active := at(t, plan, "data_controls", "clipboard", "data_out", "active"); !active.Equal(tftypes.NewValue(tftypes.Bool, false)) {
		t.Errorf("data_out.active = %v, want the configured false", active)
	}
	if action := at(t, plan, "data_controls", "clipboard", "data_out", "action"); !action.IsKnown() || !action.IsNull() {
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
	if mfa := at(t, plan, "access", "mfa_required"); !mfa.IsKnown() || !mfa.IsNull() {
		t.Errorf("access.mfa_required = %v, want null: GET reports only the action of a pre-login rule", mfa)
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
	if n := server.dryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none: an unknown configuration cannot be sent", n)
	}
	if at(t, plan, "tracking", "should_log_query_params").IsKnown() {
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
	configRaw := rawFrom(t, s, config)
	prior := config
	prior.Id = types.StringValue("0RL01")
	priorRaw := rawFrom(t, s, prior)
	plan := proposedPlan(t, s, configRaw)

	resp := resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: plan}}
	r.modifyPlan(ctx, resource.ModifyPlanRequest{
		Config: tfsdk.Config{Schema: s, Raw: configRaw},
		Plan:   tfsdk.Plan{Schema: s, Raw: plan},
		State:  tfsdk.State{Schema: s, Raw: priorRaw},
	}, &resp, fakePrivate{})

	if resp.Diagnostics.HasError() {
		t.Fatalf("want no error for a rule that is gone, got %v", resp.Diagnostics)
	}
	if !resp.Plan.Raw.Equal(plan) {
		t.Error("want the proposed plan unchanged")
	}
}
