// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	fwschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_customization_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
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

// The tfsdk tags in types.go have to match the schema's attribute set exactly,
// in both directions, or reflection fails at runtime with "Struct defines
// fields not found in object" — or the reverse. Converting an empty Controls
// against each schema's attribute types exercises every tag at once, so a
// regenerated schema that adds, drops or renames an attribute fails here
// rather than on someone's first apply.
func TestControlTagsMatchSchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if _, d := types.ObjectValueFrom(ctx, gen.ControlsValue{}.AttributeTypes(ctx), &Controls{}); d.HasError() {
		for _, e := range d.Errors() {
			t.Errorf("resource controls: %s: %s", e.Summary(), e.Detail())
		}
	}
	if _, d := types.ObjectValueFrom(ctx, dsgen.ControlsValue{}.AttributeTypes(ctx), &Controls{}); d.HasError() {
		for _, e := range d.Errors() {
			t.Errorf("datasource controls: %s: %s", e.Summary(), e.Detail())
		}
	}
}

// The three attributes core.Optional corrects. A regenerated schema that
// reverts one would otherwise plan an unknown nothing ever resolves.
func TestGenuinelyOptionalAttributes(t *testing.T) {
	t.Parallel()

	s := Schema(context.Background())
	controls, ok := s.Attributes["controls"].(fwschema.SingleNestedAttribute)
	if !ok {
		t.Fatalf("controls is %T, want an object", s.Attributes["controls"])
	}

	for _, c := range []struct{ control, attr string }{
		{"theme_color", "color"},
		{"brand_color", "color"},
		{"new_tab_page", "custom_url"},
	} {
		object, ok := controls.Attributes[c.control].(fwschema.SingleNestedAttribute)
		if !ok {
			t.Errorf("controls.%s is %T, want an object", c.control, controls.Attributes[c.control])
			continue
		}
		if object.Attributes[c.attr].IsComputed() {
			t.Errorf("controls.%s.%s is Computed: the handler only returns it when a value "+
				"is stored, so Computed leaves the plan holding an unknown", c.control, c.attr)
		}
	}
}

// The API accepts and returns an empty request_desktop_mobile_site.rules, so the
// schema must too, or importing the baseline rule fails validation.
func TestRequestDesktopMobileSiteRulesMayBeEmpty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	controls, ok := Schema(ctx).Attributes["controls"].(fwschema.SingleNestedAttribute)
	if !ok {
		t.Fatal("controls is not a single nested attribute")
	}
	requestDesktopMobileSite, ok := controls.Attributes["request_desktop_mobile_site"].(fwschema.SingleNestedAttribute)
	if !ok {
		t.Fatal("controls.request_desktop_mobile_site is not a single nested attribute")
	}
	rules, ok := requestDesktopMobileSite.Attributes["rules"].(fwschema.ListNestedAttribute)
	if !ok {
		t.Fatal("controls.request_desktop_mobile_site.rules is not a list nested attribute")
	}
	// A failed lookup in schema.go would write an empty attribute back over rules, so check its fields survived.
	if _, ok := rules.NestedObject.Attributes["domain"]; !ok {
		t.Fatal(`Attribute "controls.request_desktop_mobile_site.rules.domain" doesn't exist`)
	}
	if _, ok := rules.NestedObject.Attributes["mode"]; !ok {
		t.Fatal(`Attribute "controls.request_desktop_mobile_site.rules.mode" doesn't exist`)
	}

	empty := types.ListValueMust(rules.NestedObject.Type(), []attr.Value{})
	resp := &validator.ListResponse{}
	for _, v := range rules.Validators {
		v.ValidateList(ctx, validator.ListRequest{Path: path.Root("rules"), ConfigValue: empty}, resp)
	}
	if resp.Diagnostics.HasError() {
		t.Fatalf("rules = [] was rejected: %v", resp.Diagnostics.Errors())
	}

	// The spec caps the list at 500, and only the generated validator enforces it.
	element := rules.NestedObject.Type().ValueType(ctx)
	tooMany := types.ListValueMust(rules.NestedObject.Type(), slices.Repeat([]attr.Value{element}, 501))
	resp = &validator.ListResponse{}
	for _, v := range rules.Validators {
		v.ValidateList(ctx, validator.ListRequest{Path: path.Root("rules"), ConfigValue: tooMany}, resp)
	}
	if !resp.Diagnostics.HasError() {
		t.Fatal("rules with 501 items was accepted, want the spec's cap of 500")
	}
}
