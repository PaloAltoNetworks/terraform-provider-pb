// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
)

// TestSchema runs the schema lint and, in doing so, the overrides in schema.go —
// core.UseStateForUnknown panics on a path that no longer resolves, so a field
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

	if !attrs["name"].IsRequired() {
		t.Error("name is not Required: a group without a name is rejected by the API")
	}

	userIDs := attrs["user_ids"]
	if !userIDs.IsOptional() || userIDs.IsRequired() {
		t.Error("user_ids is not Optional: the API accepts an empty group, so omitting it must be valid")
	}
	set, ok := userIDs.(schema.SetAttribute)
	if !ok {
		t.Fatalf("user_ids is %T, want a set: the server returns members in its own order", userIDs)
	}
	if !set.IsComputed() || set.Default == nil {
		t.Error("user_ids needs a Default of an empty set: without one, an omitted user_ids plans as unknown and an empty group reads back as null")
	}

	id := attrs["id"]
	if !id.IsComputed() || id.IsRequired() || id.IsOptional() {
		t.Error("id must be Computed only: the server assigns it")
	}

	for _, name := range []string{"provider", "created_at", "last_updated", "user_group_id", "metadata"} {
		if _, ok := attrs[name]; ok {
			t.Errorf("%s is in the schema: it is server-owned and must stay in generator_config.yml ignores", name)
		}
	}
}

// The id is assigned once, so on an update the plan must carry the stored value
// instead of "(known after apply)". Without that, every member change shows a
// diff on id and the delete-then-create reading of the plan is misleading.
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

// A rename is an in-place PUT, so a RequiresReplace here would turn it into a
// delete-and-create of a group other rules point at.
func TestSchema_nameAndMembersDoNotReplace(t *testing.T) {
	t.Parallel()
	attrs := Schema(context.Background()).Attributes

	name, ok := attrs["name"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("name is %T, want a string attribute", attrs["name"])
	}
	if len(name.PlanModifiers) != 0 {
		t.Errorf("name has %d plan modifiers, want none", len(name.PlanModifiers))
	}
	ids, ok := attrs["user_ids"].(schema.SetAttribute)
	if !ok {
		t.Fatalf("user_ids is %T, want a set attribute", attrs["user_ids"])
	}
	if len(ids.PlanModifiers) != 0 {
		t.Errorf("user_ids has %d plan modifiers, want none", len(ids.PlanModifiers))
	}
}

func TestSchema_nameValidation(t *testing.T) {
	t.Parallel()

	name, ok := Schema(context.Background()).Attributes["name"].(schema.StringAttribute)
	if !ok {
		t.Fatal("name is not a string attribute")
	}

	for value, wantErr := range map[string]bool{
		"team":        false,
		"my team":     false,
		"a":           false,
		"":            true,
		" team":       true,
		"team ":       true,
		"\tteam":      true,
		"team\n":      true,
		"   ":         true,
		"two  spaces": false,
		"line\nbreak": false,
	} {
		var failed bool
		for _, v := range name.Validators {
			resp := &validator.StringResponse{}
			v.ValidateString(context.Background(), validator.StringRequest{Path: path.Root("name"), ConfigValue: types.StringValue(value)}, resp)
			failed = failed || resp.Diagnostics.HasError()
		}
		if failed != wantErr {
			t.Errorf("name %q rejected = %v, want %v", value, failed, wantErr)
		}
	}
}
