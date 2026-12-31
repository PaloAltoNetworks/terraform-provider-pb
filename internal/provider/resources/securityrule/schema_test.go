// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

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

// TestOptionalOverrides pins the core.Optional overrides in schema.go, so a
// regenerated schema that quietly makes them Computed again fails here.
func TestOptionalOverrides(t *testing.T) {
	t.Parallel()
	s := Schema(context.Background())

	// Null means "no limit for this device type", so removing the line has to
	// reach the server rather than keep the old limit in state.
	notComputed := []string{
		// The GET returns "" for an unset description, which state maps to null, so Computed would plan it unknown.
		"description",
		"controls.concurrent_number_of_devices.max_desktop_devices",
		"controls.concurrent_number_of_devices.max_mobile_devices",
	}
	for _, p := range notComputed {
		if attrAt(t, s, p).IsComputed() {
			t.Errorf("%s is Computed: removing it from configuration would keep the old value", p)
		}
	}
}

// TODO: assert the other corrections this resource depends on as they are added.

func attrAt(t *testing.T, s schema.Schema, dotted string) schema.Attribute {
	t.Helper()
	parts := strings.Split(dotted, ".")
	attrs := s.Attributes
	for i, p := range parts {
		a, ok := attrs[p]
		if !ok {
			t.Fatalf("%s: no attribute %q", dotted, p)
		}
		if i == len(parts)-1 {
			return a
		}
		nested, ok := a.(schema.SingleNestedAttribute)
		if !ok {
			t.Fatalf("%s: %q is not a single nested attribute", dotted, p)
		}
		attrs = nested.Attributes
	}
	return nil
}

func TestDescriptionRejectsEmpty(t *testing.T) {
	ctx := context.Background()
	description, ok := testkit.Attribute(t, Schema(ctx), "description").(schema.StringAttribute)
	if !ok {
		t.Fatal("description is not a string attribute")
	}

	var resp validator.StringResponse
	for _, v := range description.Validators {
		v.ValidateString(ctx, validator.StringRequest{ConfigValue: types.StringValue("")}, &resp)
	}

	if !resp.Diagnostics.HasError() {
		t.Error(`description = "" should be rejected`)
	}
}
