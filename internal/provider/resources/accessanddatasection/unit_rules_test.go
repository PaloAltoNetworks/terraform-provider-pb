// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// sectionWithAStray is section 0SC01 holding a rule, 0RL01, that the configuration does not list: a rule
// made in the UI, which a refresh put in `unlisted`. Returns the fake API and the state that holds it.
func sectionWithAStray(ctx context.Context, t *testing.T) (*fakePolicy, Model) {
	t.Helper()
	server := newFakePolicy(t)
	server.sections["0SC01"] = "engineering"
	server.rows = []map[string]any{
		{"id": "0SC01", "type": "Section"},
		{"id": "0RL01", "type": "Rule", "name": "made in the UI", "section": "0SC01"},
	}
	state := model(ctx, types.StringValue("0SC01"), types.StringValue("engineering"), nothingPlaced(ctx))
	state.Unlisted = types.MapValueMust(types.StringType, map[string]attr.Value{"0RL01": types.StringValue("rule made in the UI")})
	return server, state
}

func deletedPaths(server *fakePolicy) []string {
	var out []string
	for _, d := range server.writes("DELETE") {
		out = append(out, d.path)
	}
	return out
}

// The API does not delete a section that still holds rules, so a destroy deletes the rules first, the
// unlisted ones too, and then the section.
func TestDeleteDeletesTheRulesOfTheSectionBeforeTheSection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, state := sectionWithAStray(ctx, t)
	r := server.resource()
	s := Schema(ctx)

	resp := resource.DeleteResponse{}
	r.Delete(ctx, resource.DeleteRequest{State: tfsdk.State{Schema: s, Raw: rawOf(t, s, state)}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}

	want := []string{"/v1/policy/access-and-data/rules/0RL01", "/v1/policy/access-and-data/sections/0SC01"}
	if got := deletedPaths(server); !slices.Equal(got, want) {
		t.Errorf("the rules go first, then the section: got %v, want %v", got, want)
	}
}

// An apply deletes a rule the section holds and the configuration does not list, which is what the plan
// warned about, and leaves the section itself.
func TestUpdateDeletesTheRulesTheConfigurationDoesNotList(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, state := sectionWithAStray(ctx, t)
	r := server.resource()
	s := Schema(ctx)

	planned := model(ctx, types.StringValue("0SC01"), types.StringValue("engineering"), nothingPlaced(ctx))
	req := resource.UpdateRequest{
		Plan:   tfsdk.Plan{Schema: s, Raw: rawOf(t, s, planned)},
		State:  tfsdk.State{Schema: s, Raw: rawOf(t, s, state)},
		Config: tfsdk.Config{Schema: s, Raw: rawOf(t, s, model(ctx, types.StringNull(), types.StringValue("engineering"), types.MapNull(placementTypes(ctx).Placement)))},
	}
	resp := resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: rawOf(t, s, state)}}
	r.update(ctx, req, &resp, discardPrivate{})
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}

	want := []string{"/v1/policy/access-and-data/rules/0RL01"}
	if got := deletedPaths(server); !slices.Equal(got, want) {
		t.Errorf("only the unlisted rule is deleted: got %v, want %v", got, want)
	}
	var after Model
	if d := resp.State.Get(ctx, &after); d.HasError() {
		t.Fatal(d)
	}
	if len(after.Unlisted.Elements()) != 0 {
		t.Errorf("nothing is unlisted once the rule is deleted: %v", after.Unlisted)
	}
}

// build is an object of the given type with every attribute null but the ones set.
func build(t *testing.T, typ tftypes.Type, set map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	obj, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("not an object type: %v", typ)
	}
	attrs := map[string]tftypes.Value{}
	for name, attrType := range obj.AttributeTypes {
		attrs[name] = tftypes.NewValue(attrType, nil)
	}
	for name, v := range set {
		attrs[name] = v
	}
	return tftypes.NewValue(obj, attrs)
}

// minimalRule is the least a rule needs to be valid: a name, a mode, an access action, an applications
// block and a log level. typ is the type of a rule written inline, or of a rule's content.
func minimalRule(t *testing.T, typ tftypes.Type, extra map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	obj, _ := typ.(tftypes.Object)
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	set := map[string]tftypes.Value{
		"name":         str("first rule"),
		"mode":         str("active"),
		"access":       build(t, obj.AttributeTypes["access"], map[string]tftypes.Value{"action": str("allow")}),
		"applications": build(t, obj.AttributeTypes["applications"], nil),
		"tracking":     build(t, obj.AttributeTypes["tracking"], map[string]tftypes.Value{"log_level": str("on")}),
	}
	for k, v := range extra {
		set[k] = v
	}
	return build(t, typ, set)
}

// A create that fails after it made a rule keeps that rule in the state, which Terraform marks tainted, so
// that the next apply deletes it instead of leaving it in the policy with nothing pointing at it. Here the
// rule is written and then cannot be read back.
func TestCreateKeepsTheRulesItMadeWhenALaterStepFails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakePolicy(t)
	r := server.resource()
	s := Schema(ctx)
	pt := placementTypes(ctx)

	rulesType, _ := s.Attributes["rules"].GetType().TerraformType(ctx).(tftypes.List)
	elementType, _ := rulesType.ElementType.(tftypes.Object)
	configRaw := rawOf(t, s, model(ctx, types.StringNull(), types.StringValue("engineering"), types.MapNull(pt.Placement)))
	var attrs map[string]tftypes.Value
	if err := configRaw.As(&attrs); err != nil {
		t.Fatal(err)
	}
	inline := minimalRule(t, elementType, map[string]tftypes.Value{
		"tf_name":  tftypes.NewValue(tftypes.String, "first"),
		"position": tftypes.NewValue(tftypes.Number, 10),
	})
	attrs["rules"] = tftypes.NewValue(rulesType, []tftypes.Value{inline})
	config := tfsdk.Config{Schema: s, Raw: tftypes.NewValue(configRaw.Type(), attrs)}

	contentValue, err := pt.Content.ValueFromTerraform(ctx, minimalRule(t, pt.Content.TerraformType(ctx), nil))
	if err != nil {
		t.Fatal(err)
	}
	content, _ := contentValue.(types.Object)
	placed := types.ObjectValueMust(pt.Placement.AttrTypes, map[string]attr.Value{
		"kind": types.StringValue(shared.OrderKindRule), "position": types.Int64Value(10), "item_id": types.StringUnknown(),
		"title": types.StringNull(), "content": content, "rules": types.MapNull(pt.Entry),
	})
	planned := model(ctx, types.StringUnknown(), types.StringValue("engineering"), types.MapValueMust(pt.Placement, map[string]attr.Value{"first": placed}))

	req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: s, Raw: rawOf(t, s, planned)}, Config: config}
	resp := resource.CreateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	r.create(ctx, req, &resp, discardPrivate{})

	if !resp.Diagnostics.HasError() {
		t.Fatal("a rule that cannot be read back fails the create")
	}
	if len(server.writes("POST")) != 2 {
		t.Fatalf("the section and the rule were both created, got %v; diagnostics: %v", server.writes("POST"), resp.Diagnostics)
	}
	if resp.State.Raw.IsNull() {
		t.Fatal("the state must hold what was made, or the section is left behind with nothing pointing at it")
	}
	var state Model
	if d := resp.State.Get(ctx, &state); d.HasError() {
		t.Fatal(d)
	}
	entry, ok := state.Placements.Elements()["first"].(types.Object)
	id, _ := entry.Attributes()["item_id"].(types.String)
	if !ok || id.ValueString() == "" {
		t.Errorf("the rule that was made is in placements with its id, so that the next apply deletes it: %v", state.Placements)
	}
}
