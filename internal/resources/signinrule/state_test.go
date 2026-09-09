// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
)

// A recorded GET, kept verbatim so the decoding is exercised too. Trimming it to
// the fields the test asserts would hide a tag that does not match the API.
const recordedResponse = `{
  "id": "0RL01ABCDEF",
  "name": "example",
  "mode": "active",
  "action": "block",
  "description": "",
  "priority": 7,
  "section": null,
  "scope": {
    "deviceGroups": {"deviceGroups": [], "isAny": false},
    "locations":    {"locations": [], "isAny": false},
    "privateIps":   {"privateIps": ["10.0.0.0/8"], "isAny": false},
    "publicIps":    {"publicIps": [], "isAny": false},
    "users":        {"users": [], "userGroups": [], "isAny": true}
  }
}`

func decodeResponse(t *testing.T) Response {
	t.Helper()
	var api Response
	if err := json.Unmarshal([]byte(recordedResponse), &api); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	return api
}

func TestStateFromAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	got := definition{}.StateFromAPI(ctx, decodeResponse(t), planWithPositioning(ctx, t), &diags)
	fatalOn(t, diags)

	if got.Id.ValueString() != "0RL01ABCDEF" {
		t.Errorf("id = %q, want 0RL01ABCDEF", got.Id.ValueString())
	}
	if got.Priority.ValueInt64() != 7 {
		t.Errorf("priority = %d, want 7", got.Priority.ValueInt64())
	}

	// The API returns an unset description as "". Left as "", an unconfigured
	// description plans a change to "" on every run.
	if !got.Description.IsNull() {
		t.Errorf("description = %v, want null: the API's \"\" must normalise to null",
			got.Description)
	}

	// A rule in no section must be a null object, not an object of nulls.
	if !got.Section.IsNull() {
		t.Errorf("section = %v, want null", got.Section)
	}

	// positioning is write-only: the response does not carry it, so the value
	// the plan supplied has to survive untouched. This is the assertion that
	// fails if StateFromAPI ever starts from a zero model instead of current.
	if got.Positioning.IsNull() || got.Positioning.IsUnknown() {
		t.Error("positioning was lost: it is write-only and must be carried over from base")
	}
}

// TestStateFromAPIOverwritesDrift is the mirror of the positioning case. An
// attribute the API *does* own must be taken from the response even when current
// holds something different, or genuine drift is invisible.
func TestStateFromAPIOverwritesDrift(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	current := planWithPositioning(ctx, t)
	current.Name = types.StringValue("stale-name")
	current.Mode = types.StringValue("disabled")
	current.Description = types.StringValue("stale description")

	var diags diag.Diagnostics
	got := definition{}.StateFromAPI(ctx, decodeResponse(t), current, &diags)
	fatalOn(t, diags)

	if got.Name.ValueString() != "example" {
		t.Errorf("name = %q, want example: the response must win over prior state",
			got.Name.ValueString())
	}
	if got.Mode.ValueString() != "active" {
		t.Errorf("mode = %q, want active", got.Mode.ValueString())
	}
	if !got.Description.IsNull() {
		t.Errorf("description = %v, want null: a description cleared server-side must clear in state",
			got.Description)
	}
}

// TestStateFromAPIScope checks the shared scope conversion lands in this
// package's generated types with the right shape.
func TestStateFromAPIScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	got := definition{}.StateFromAPI(ctx, decodeResponse(t), planWithPositioning(ctx, t), &diags)
	fatalOn(t, diags)

	scope, d := got.Scope.ToObjectValue(ctx)
	fatalOn(t, d)

	for _, dimension := range []string{"users", "private_ips", "device_groups", "locations", "public_ips"} {
		v, ok := scope.Attributes()[dimension]
		if !ok {
			t.Errorf("scope has no %s dimension", dimension)
			continue
		}
		// The API always returns every dimension, so none may come back null:
		// null and an empty selection are different values, and returning the
		// wrong one plans a diff forever.
		if v.IsNull() {
			t.Errorf("scope.%s is null, want the value the API returned", dimension)
		}
	}
}

// TestDataSourceStateFromAPI covers the data source's model. It shares the conversions
// underneath but not the types, so a field added to one and forgotten in the
// other shows up here.
func TestDataSourceStateFromAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	got := itemDefinition{}.StateFromAPI(ctx, decodeResponse(t), &diags)
	fatalOn(t, diags)

	if got.Id.ValueString() != "0RL01ABCDEF" {
		t.Errorf("id = %q, want 0RL01ABCDEF", got.Id.ValueString())
	}
	if got.Priority.ValueInt64() != 7 {
		t.Errorf("priority = %d, want 7", got.Priority.ValueInt64())
	}
	if !got.Description.IsNull() {
		t.Errorf("description = %v, want null", got.Description)
	}
	if !got.Section.IsNull() {
		t.Errorf("section = %v, want null", got.Section)
	}
	if got.Scope.IsNull() {
		t.Error("scope is null, want the response scope")
	}
}

// planWithPositioning is what the engine hands StateFromAPI on create: the plan,
// carrying the write-only positioning the response will not echo.
func planWithPositioning(ctx context.Context, t *testing.T) gen.SignInRuleModel {
	t.Helper()

	target, d := types.ObjectValue(gen.TargetValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"position":   types.StringValue("top"),
		"section_id": types.StringNull(),
		"anchor":     types.ObjectNull(gen.AnchorValue{}.AttributeTypes(ctx)),
	})
	fatalOn(t, d)
	positioning, d := gen.NewPositioningValue(
		gen.PositioningValue{}.AttributeTypes(ctx),
		map[string]attr.Value{"target": target},
	)
	fatalOn(t, d)

	return gen.SignInRuleModel{
		Name:        types.StringValue("example"),
		Mode:        types.StringValue("active"),
		Action:      types.StringValue("block"),
		Positioning: positioning,
	}
}
