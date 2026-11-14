// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// fakePolicy answers for the sections of a policy and its listing, which is all a section without rules
// needs. A rule is only a row of the listing, a section's rules following it.
type fakePolicy struct {
	*httptest.Server
	mu       sync.Mutex
	sections map[string]string
	rows     []map[string]any
	requests []seen
	next     int
}

type seen struct {
	method, path string
	body         map[string]any
}

func newFakePolicy(t *testing.T) *fakePolicy {
	t.Helper()
	f := &fakePolicy{sections: map[string]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.requests = append(f.requests, seen{r.Method, r.URL.Path, body})
		w.Header().Set("Content-Type", "application/json")

		const sections = "/v1/policy/access-and-data/sections"
		const rules = "/v1/policy/access-and-data/rules"
		id := strings.TrimPrefix(r.URL.Path, sections+"/")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/policy/access-and-data":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": f.listing(), "pageInfo": map[string]any{"hasNextPage": false}})
		case r.Method == http.MethodPost && r.URL.Path == rules:
			f.next++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "0RL0" + string(rune('0'+f.next))})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, rules+"/"):
			// The rule was written, but reading it back fails: what a create that stops half way looks like.
			w.WriteHeader(http.StatusInternalServerError)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, rules+"/"):
			ruleID := strings.TrimPrefix(r.URL.Path, rules+"/")
			f.rows = slices.DeleteFunc(f.rows, func(row map[string]any) bool { return row["id"] == ruleID })
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == sections:
			f.next++
			newID := "0SC0" + string(rune('0'+f.next))
			f.sections[newID], _ = body["name"].(string)
			f.rows = append(f.rows, map[string]any{"id": newID, "type": "Section"})
			_ = json.NewEncoder(w).Encode(map[string]any{"id": newID})
		case strings.HasPrefix(r.URL.Path, sections+"/") && f.sections[id] == "":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "name": f.sections[id]})
		case r.Method == http.MethodPatch:
			f.sections[id], _ = body["name"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
		case r.Method == http.MethodDelete:
			delete(f.sections, id)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

// listing is the policy as the API lists it: every row has a position, the section's name and the
// section of its rules.
func (f *fakePolicy) listing() []map[string]any {
	var out []map[string]any
	for i, row := range f.rows {
		item := map[string]any{"id": row["id"], "type": row["type"], "position": i, "name": "row"}
		rowID, _ := row["id"].(string)
		if row["type"] == "Section" {
			item["name"] = f.sections[rowID]
		} else {
			item["name"] = row["name"]
		}
		if section, ok := row["section"].(string); ok {
			item["section"] = map[string]any{"id": section, "name": f.sections[section]}
		}
		out = append(out, item)
	}
	return out
}

func (f *fakePolicy) writes(method string) []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []seen
	for _, r := range f.requests {
		if r.method == method {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakePolicy) resource() *Resource {
	c := client.New(f.URL, "token")
	shared.SetPolicyManagement(c, map[string]string{shared.PolicyAccessAndData: shared.ManageSections})
	return &Resource{api: API{http: c}, http: c}
}

// model is a Model as the plan or the state holds it: no rules, since they are write-only.
func model(ctx context.Context, id, name types.String, placements types.Map) Model {
	s := Schema(ctx)
	rules, _ := s.Attributes["rules"].GetType().(types.ListType)
	return Model{Id: id, Name: name, Rules: types.ListNull(rules.ElemType), Placements: placements, Unlisted: shared.EmptyUnlisted()}
}

func nothingPlaced(ctx context.Context) types.Map {
	return types.MapValueMust(placementTypes(ctx).Placement, map[string]attr.Value{})
}

func rawOf(t *testing.T, s rschema.Schema, m Model) tftypes.Value {
	t.Helper()
	holder := tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(context.Background()), nil)}
	if d := holder.Set(context.Background(), &m); d.HasError() {
		t.Fatal(d)
	}
	return holder.Raw
}

func TestSchemaHoldsTheRulesAsWriteOnlyAndPlacementsAsComputed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)
	if d := s.ValidateImplementation(ctx); d.HasError() {
		t.Fatalf("the framework rejects the schema: %v", d)
	}

	rules, ok := s.Attributes["rules"].(rschema.ListNestedAttribute)
	if !ok || !rules.WriteOnly || !rules.Optional || rules.Computed {
		t.Errorf("rules must be an optional write-only list: %+v", s.Attributes["rules"])
	}
	for _, name := range []string{"placements", "unlisted"} {
		a, ok := s.Attributes[name].(rschema.MapAttribute)
		if !ok || !a.Computed || a.Optional || a.Required {
			t.Errorf("%s must be computed only: %+v", name, s.Attributes[name])
		}
	}
	for _, name := range []string{"tf_name", "position", "name", "applications"} {
		if _, ok := rules.NestedObject.Attributes[name]; !ok {
			t.Errorf("an inline rule has %s", name)
		}
	}
	if _, ok := rules.NestedObject.Attributes["id"]; ok {
		t.Error("an inline rule has no id")
	}
}

func TestCreateMakesTheSectionAtTheBottomOfThePolicy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakePolicy(t)
	r := server.resource()
	s := Schema(ctx)
	planned := model(ctx, types.StringUnknown(), types.StringValue("engineering"), nothingPlaced(ctx))

	req := resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: rawOf(t, s, planned)},
		Config: tfsdk.Config{Schema: s, Raw: rawOf(t, s, model(ctx, types.StringNull(), types.StringValue("engineering"), types.MapNull(placementTypes(ctx).Placement)))},
	}
	resp := resource.CreateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	r.create(ctx, req, &resp, discardPrivate{})
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}

	posts := server.writes("POST")
	if len(posts) != 1 {
		t.Fatalf("one section is created, got %d requests", len(posts))
	}
	target, _ := posts[0].body["positioning"].(map[string]any)["target"].(map[string]any)
	if posts[0].body["name"] != "engineering" || target["position"] != "bottom" {
		t.Errorf("a new section goes to the bottom of the policy: %v", posts[0].body)
	}
	if _, has := target["sectionId"]; has {
		t.Error("a section cannot be in a section")
	}
	if len(server.writes("PUT")) != 0 {
		t.Errorf("a section with no rules has nothing to put in order: %v", server.writes("PUT"))
	}

	var state Model
	if d := resp.State.Get(ctx, &state); d.HasError() {
		t.Fatal(d)
	}
	if state.Id.ValueString() == "" || state.Name.ValueString() != "engineering" {
		t.Errorf("got %+v", state)
	}
	if state.Placements.IsNull() || state.Placements.IsUnknown() || len(state.Placements.Elements()) != 0 {
		t.Errorf("an empty section places nothing: %v", state.Placements)
	}
	if !state.Rules.IsNull() {
		t.Error("the rules are write-only and must not be stored")
	}
}

func TestUpdateRenamesTheSectionOnlyWhenTheNameChanged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakePolicy(t)
	r := server.resource()
	server.sections["0SC01"] = "old"
	server.rows = append(server.rows, map[string]any{"id": "0SC01", "type": "Section"})
	s := Schema(ctx)
	state := model(ctx, types.StringValue("0SC01"), types.StringValue("old"), nothingPlaced(ctx))
	config := tfsdk.Config{Schema: s, Raw: rawOf(t, s, model(ctx, types.StringNull(), types.StringValue("new"), types.MapNull(placementTypes(ctx).Placement)))}

	update := func(name string) {
		planned := model(ctx, types.StringValue("0SC01"), types.StringValue(name), nothingPlaced(ctx))
		req := resource.UpdateRequest{
			Plan: tfsdk.Plan{Schema: s, Raw: rawOf(t, s, planned)}, State: tfsdk.State{Schema: s, Raw: rawOf(t, s, state)}, Config: config,
		}
		resp := resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawOf(t, s, state)}}
		r.update(ctx, req, &resp, discardPrivate{})
		if resp.Diagnostics.HasError() {
			t.Fatal(resp.Diagnostics)
		}
	}

	update("old")
	if len(server.writes("PATCH")) != 0 {
		t.Errorf("the name did not change, got %v", server.writes("PATCH"))
	}
	update("new")
	patches := server.writes("PATCH")
	if len(patches) != 1 || patches[0].body["name"] != "new" || patches[0].body["positioning"] != nil {
		t.Errorf("a rename sends the name and never repositions: %v", patches)
	}
}

func TestDeleteDeletesTheSection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakePolicy(t)
	r := server.resource()
	server.sections["0SC01"] = "doomed"
	server.rows = append(server.rows, map[string]any{"id": "0SC01", "type": "Section"})
	s := Schema(ctx)

	req := resource.DeleteRequest{State: tfsdk.State{Schema: s, Raw: rawOf(t, s, model(ctx, types.StringValue("0SC01"), types.StringValue("doomed"), nothingPlaced(ctx)))}}
	resp := resource.DeleteResponse{}
	r.Delete(ctx, req, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if len(server.writes("DELETE")) != 1 || len(server.sections) != 0 {
		t.Errorf("the section is deleted: %v", server.writes("DELETE"))
	}
}

func TestReadDropsASectionThatIsGone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakePolicy(t)
	r := server.resource()
	s := Schema(ctx)
	state := rawOf(t, s, model(ctx, types.StringValue("0SC09"), types.StringValue("gone"), nothingPlaced(ctx)))

	resp := resource.ReadResponse{State: tfsdk.State{Schema: s, Raw: state}}
	r.read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: s, Raw: state}}, &resp, nil)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		t.Error("a section deleted outside Terraform must leave the state")
	}
}

func TestReadListsTheRulesTheStateDoesNotPlaceAsUnlisted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakePolicy(t)
	r := server.resource()
	server.sections["0SC01"] = "engineering"
	server.rows = []map[string]any{
		{"id": "0SC01", "type": "Section"},
		{"id": "0RL01", "type": "Rule", "name": "made in the UI", "section": "0SC01"},
	}
	s := Schema(ctx)
	state := rawOf(t, s, model(ctx, types.StringValue("0SC01"), types.StringValue("engineering"), nothingPlaced(ctx)))

	resp := resource.ReadResponse{State: tfsdk.State{Schema: s, Raw: state}}
	r.read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: s, Raw: state}}, &resp, nil)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	var got Model
	if d := resp.State.Get(ctx, &got); d.HasError() {
		t.Fatal(d)
	}
	text, ok := got.Unlisted.Elements()["0RL01"].(types.String)
	if !ok || !strings.Contains(text.ValueString(), "made in the UI") {
		t.Errorf("a rule the state does not place is unlisted: %v", got.Unlisted)
	}
	if len(got.Placements.Elements()) != 0 {
		t.Errorf("and is not placed: %v", got.Placements)
	}
}

func TestModifyPlanRefusesASectionWhenThePolicyIsManagedAsAWhole(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakePolicy(t)
	r := server.resource()
	shared.SetPolicyManagement(r.http, nil)
	s := Schema(ctx)
	planRaw := rawOf(t, s, model(ctx, types.StringUnknown(), types.StringValue("engineering"), types.MapUnknown(placementTypes(ctx).Placement)))

	var resp resource.ModifyPlanResponse
	resp.Plan = tfsdk.Plan{Schema: s, Raw: planRaw}
	r.modifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: rawOf(t, s, model(ctx, types.StringNull(), types.StringValue("engineering"), types.MapNull(placementTypes(ctx).Placement)))},
		State:  tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)},
	}, &resp, nil)

	if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics.Errors()[0].Detail(), `policy_management = { access_and_data = "sections" }`) {
		t.Errorf("the error must say how to allow sections: %v", resp.Diagnostics)
	}
}

func TestModifyPlanPlansAnEmptySectionAsNothingPlaced(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakePolicy(t)
	r := server.resource()
	s := Schema(ctx)
	planRaw := rawOf(t, s, model(ctx, types.StringUnknown(), types.StringValue("engineering"), types.MapUnknown(placementTypes(ctx).Placement)))

	var resp resource.ModifyPlanResponse
	resp.Plan = tfsdk.Plan{Schema: s, Raw: planRaw}
	r.modifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: planRaw},
		Config: tfsdk.Config{Schema: s, Raw: rawOf(t, s, model(ctx, types.StringNull(), types.StringValue("engineering"), types.MapNull(placementTypes(ctx).Placement)))},
		State:  tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)},
	}, &resp, nil)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}

	var planned Model
	if d := resp.Plan.Get(ctx, &planned); d.HasError() {
		t.Fatal(d)
	}
	if planned.Placements.IsUnknown() || len(planned.Placements.Elements()) != 0 || planned.Unlisted.IsUnknown() {
		t.Errorf("the plan says exactly what the section will hold: %v %v", planned.Placements, planned.Unlisted)
	}
	if len(server.requests) != 0 {
		t.Errorf("planning an empty section needs no API call, got %v", server.requests)
	}
}

// element is a rule as written in the configuration, with every attribute null but the two Terraform's own.
func element(t *testing.T, elementType tftypes.Object, name string, position int64) tftypes.Value {
	t.Helper()
	attrs := map[string]tftypes.Value{}
	for attrName, attrType := range elementType.AttributeTypes {
		attrs[attrName] = tftypes.NewValue(attrType, nil)
	}
	attrs["tf_name"] = tftypes.NewValue(tftypes.String, name)
	attrs["position"] = tftypes.NewValue(tftypes.Number, position)
	return tftypes.NewValue(elementType, attrs)
}

func TestValidateConfigReportsTheRulesOnTheirOwn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := Schema(ctx)
	rulesType, _ := s.Attributes["rules"].GetType().TerraformType(ctx).(tftypes.List)
	elementType, _ := rulesType.ElementType.(tftypes.Object)

	config := func(rules ...tftypes.Value) tfsdk.Config {
		raw := rawOf(t, s, model(ctx, types.StringNull(), types.StringValue("engineering"), types.MapNull(placementTypes(ctx).Placement)))
		var attrs map[string]tftypes.Value
		if err := raw.As(&attrs); err != nil {
			t.Fatal(err)
		}
		attrs["rules"] = tftypes.NewValue(rulesType, rules)
		return tfsdk.Config{Schema: s, Raw: tftypes.NewValue(raw.Type(), attrs)}
	}
	validate := func(c tfsdk.Config) diag.Diagnostics {
		var resp resource.ValidateConfigResponse
		(&Resource{}).ValidateConfig(ctx, resource.ValidateConfigRequest{Config: c}, &resp)
		return resp.Diagnostics
	}

	if d := validate(config(element(t, elementType, "a", 10), element(t, elementType, "b", 20))); d.HasError() {
		t.Errorf("rules in order are valid: %v", d)
	}
	d := validate(config(element(t, elementType, "a", 20), element(t, elementType, "b", 10)))
	if !d.HasError() || !strings.Contains(d.Errors()[0].Summary(), "out of order") {
		t.Errorf("rules out of order are reported: %v", d)
	}
	d = validate(config(element(t, elementType, "a", 10), element(t, elementType, "a", 20)))
	if !d.HasError() || !strings.Contains(d.Errors()[0].Summary(), "tf_name used twice") {
		t.Errorf("a tf_name used twice is reported: %v", d)
	}
}

// A refresh that finds rules the configuration does not list puts them in `unlisted`. The plan then says
// the apply will delete them: unlisted goes back to empty, with a warning that names them.
func TestModifyPlanShowsUnlistedRulesBeingDeleted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakePolicy(t)
	r := server.resource()
	s := Schema(ctx)

	stray := types.MapValueMust(types.StringType, map[string]attr.Value{"0RL01": types.StringValue("rule made in the UI")})
	state := model(ctx, types.StringValue("0SC01"), types.StringValue("engineering"), nothingPlaced(ctx))
	state.Unlisted = stray
	proposed := state
	proposed.Placements = types.MapUnknown(placementTypes(ctx).Placement)

	var resp resource.ModifyPlanResponse
	resp.Plan = tfsdk.Plan{Schema: s, Raw: rawOf(t, s, proposed)}
	r.modifyPlan(ctx, resource.ModifyPlanRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: rawOf(t, s, proposed)},
		Config: tfsdk.Config{Schema: s, Raw: rawOf(t, s, model(ctx, types.StringNull(), types.StringValue("engineering"), types.MapNull(placementTypes(ctx).Placement)))},
		State:  tfsdk.State{Schema: s, Raw: rawOf(t, s, state)},
	}, &resp, nil)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}

	var planned Model
	if d := resp.Plan.Get(ctx, &planned); d.HasError() {
		t.Fatal(d)
	}
	if len(planned.Unlisted.Elements()) != 0 {
		t.Errorf("the apply deletes them, so the plan holds none: %v", planned.Unlisted)
	}
	if len(resp.Diagnostics.Warnings()) != 1 || !strings.Contains(resp.Diagnostics.Warnings()[0].Detail(), "rule made in the UI") {
		t.Errorf("the plan warns and names what is deleted: %v", resp.Diagnostics)
	}
}
