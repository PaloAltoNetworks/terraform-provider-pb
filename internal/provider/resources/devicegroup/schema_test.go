// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
)

// TestSchema runs the schema lint and, in doing so, the overrides in schema.go —
// core.Optional and friends panic on a path that no longer resolves, so a field
// renamed in the spec fails here rather than silently disabling an override.
//
// No credentials needed: this runs on every pull request.
func TestSchema(t *testing.T) {
	t.Parallel()
	testkit.AssertSchema(t, Schema(context.Background()))
}

func TestSchema_attributeFlags(t *testing.T) {
	t.Parallel()
	attrs := Schema(context.Background()).Attributes

	for _, name := range []string{"name", "platform"} {
		if !attrs[name].IsRequired() {
			t.Errorf("%s is not Required: the API rejects a POST or PUT without it", name)
		}
	}

	id := attrs["id"]
	if !id.IsComputed() || id.IsRequired() || id.IsOptional() {
		t.Error("id must be Computed only: the server assigns it")
	}

	for _, name := range []string{"devices", "provider", "configuration_version", "created_at", "created_by", "updated_at", "updated_by", "device_group_id"} {
		if _, ok := attrs[name]; ok {
			t.Errorf("%s is in the schema: it is server-owned and must stay in generator_config.yml ignores", name)
		}
	}
}

// A Computed check would plan "(known after apply)" whenever it is not configured, and one removed
// from configuration would be kept instead of disabled. The fields inside a check stay Optional+Computed
// as generated, so a server default cloud-apps adds later is accepted rather than failing the apply.
func TestSchema_postureChecksAreOptional(t *testing.T) {
	t.Parallel()
	checks, ok := Schema(context.Background()).Attributes["attributes"].(schema.SingleNestedAttribute)
	if !ok {
		t.Fatalf("attributes is %T, want a single nested attribute", Schema(context.Background()).Attributes["attributes"])
	}
	if checks.IsComputed() || checks.IsRequired() {
		t.Error("attributes must be plain Optional: a group with no posture checks is valid")
	}
	if len(checks.Attributes) != 28 {
		t.Errorf("attributes holds %d checks, want 28", len(checks.Attributes))
	}

	for name, check := range checks.Attributes {
		if check.IsComputed() || check.IsRequired() {
			t.Errorf("attributes.%s must be plain Optional", name)
		}
		nested, ok := check.(schema.SingleNestedAttribute)
		if !ok {
			t.Errorf("attributes.%s is %T, want a single nested attribute", name, check)
			continue
		}
		if !nested.Attributes["enabled"].IsRequired() {
			t.Errorf("attributes.%s.enabled is not Required: the API rejects a check without it", name)
		}
		walkNested(name, nested.Attributes, func(path string, a schema.Attribute) {
			if a.IsOptional() && a.IsComputed() && !hasBoolDefault(a) {
				t.Errorf("attributes.%s is Optional+Computed without a default, so an omitted value plans unknown", path)
			}
		})
	}
}

// hasBoolDefault reports whether a is a bool with a default, the only kind of field that stays Computed.
func hasBoolDefault(a schema.Attribute) bool {
	b, ok := a.(schema.BoolAttribute)
	return ok && b.Default != nil
}

func walkNested(prefix string, attrs map[string]schema.Attribute, visit func(path string, a schema.Attribute)) {
	for name, a := range attrs {
		path := prefix + "." + name
		visit(path, a)
		switch n := a.(type) {
		case schema.SingleNestedAttribute:
			walkNested(path, n.Attributes, visit)
		case schema.ListNestedAttribute:
			walkNested(path, n.NestedObject.Attributes, visit)
		case schema.SetNestedAttribute:
			walkNested(path, n.NestedObject.Attributes, visit)
		}
	}
}

// The id is assigned once, so on an update the plan must carry the stored value
// instead of "(known after apply)".
func TestSchema_idStaysStableAcrossUpdates(t *testing.T) {
	t.Parallel()
	id, ok := Schema(context.Background()).Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("id is %T, want a string attribute", Schema(context.Background()).Attributes["id"])
	}
	req := planmodifier.StringRequest{
		StateValue: types.StringValue("g1"),
		PlanValue:  types.StringUnknown(),
		State:      tfsdk.State{Raw: tftypes.NewValue(tftypes.String, "present")},
	}
	resp := &planmodifier.StringResponse{PlanValue: req.PlanValue}
	for _, m := range id.PlanModifiers {
		m.PlanModifyString(context.Background(), req, resp)
	}
	if resp.PlanValue.ValueString() != "g1" {
		t.Errorf("planned id = %v, want the stored g1", resp.PlanValue)
	}
}
