// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_device_group"
)

// withValueAt replaces one nested value; the wire types hold required fields as plain strings and bools, so JSON cannot express a null one.
func withValueAt(t *testing.T, attributes gen.AttributesValue, unknown bool, steps ...any) gen.AttributesValue {
	t.Helper()
	ctx := context.Background()
	target := tftypes.NewAttributePath()
	for _, s := range steps {
		switch s := s.(type) {
		case string:
			target = target.WithAttributeName(s)
		case int:
			target = target.WithElementKeyInt(s)
		}
	}
	raw, err := attributes.ToTerraformValue(ctx)
	if err != nil {
		t.Fatalf("to terraform value: %v", err)
	}
	found := false
	raw, err = tftypes.Transform(raw, func(p *tftypes.AttributePath, v tftypes.Value) (tftypes.Value, error) {
		if !p.Equal(target) {
			return v, nil
		}
		found = true
		if unknown {
			return tftypes.NewValue(v.Type(), tftypes.UnknownValue), nil
		}
		return tftypes.NewValue(v.Type(), nil), nil
	})
	if err != nil || !found {
		t.Fatalf("replacing %v: found %v, err %v", target, found, err)
	}
	v, err := attributes.Type(ctx).ValueFromTerraform(ctx, raw)
	if err != nil {
		t.Fatalf("from terraform value: %v", err)
	}
	return as[gen.AttributesValue](t, v)
}

func validatedAttributes(platform string, attributes gen.AttributesValue) gen.DeviceGroupModel {
	m := group("", "laptops", attributes)
	m.Platform = types.StringValue(platform)
	return m
}

var requiredCases = []struct {
	name, platform, json string
	steps                []any
	wantPath, wantText   string
}{
	{"list entry field", "Desktop Browser", `{"registry":{"enabled":true,"regKeys":[{"path":"HKEY_USERS\\x"}]}}`,
		[]any{"registry", "reg_keys", 0, "path"}, "attributes.registry.reg_keys[0].path", "path is required in each reg_keys entry"},
	{"object field", "Desktop Browser", `{"endpointProtection":{"enabled":true,"lastDefinitionUpdate":{"enabled":true,"timeframe":"1 week"}}}`,
		[]any{"endpoint_protection", "last_definition_update", "timeframe"}, "attributes.endpoint_protection.last_definition_update.timeframe", "timeframe is required in last_definition_update"},
	{"field in a list under an object", "Desktop Browser", `{"osVersion":{"enabled":true,"windows":{"versions":[{"enabled":true,"major":"10"}]}}}`,
		[]any{"os_version", "windows", "versions", 0, "major"}, "attributes.os_version.windows.versions[0].major", "major is required in each versions entry"},
	{"bool in an object", "Mobile Browser", mobileOs(true, `[{"enabled":true,"version":"17","latest":true}]`),
		[]any{"mobile_os_version", "ios", "any"}, "attributes.mobile_os_version.ios.any", "any is required in ios"},
	{"list itself", "Mobile Browser", mobileOs(true, `[{"enabled":true,"version":"17","latest":true}]`),
		[]any{"mobile_os_version", "ios", "os"}, "attributes.mobile_os_version.ios.os", "os is required in ios"},
}

func TestValidate_requiredFieldMissingIsRejected(t *testing.T) {
	t.Parallel()
	for _, tc := range requiredCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			attributes := withValueAt(t, plannedAttributes(t, tc.json), false, tc.steps...)
			assertRejected(t, validatedModel(validatedAttributes(tc.platform, attributes)), tc.wantPath, tc.wantText)
		})
	}
}

func TestValidate_requiredFieldSetPasses(t *testing.T) {
	t.Parallel()
	for _, tc := range requiredCases {
		assertAccepted(t, validatedModel(validatedAttributes(tc.platform, plannedAttributes(t, tc.json))))
	}
}

func TestValidate_requiredFieldUnknownPasses(t *testing.T) {
	t.Parallel()
	for _, tc := range requiredCases {
		attributes := withValueAt(t, plannedAttributes(t, tc.json), true, tc.steps...)
		if diags := validatedModel(validatedAttributes(tc.platform, attributes)); diags.HasError() {
			t.Errorf("%s: %s", tc.name, errorText(diags))
		}
	}
}

// Each entry must name a real field that the schema leaves Optional+Computed; a Required one is checked by Terraform already.
func TestRequiredFields_matchTheSchema(t *testing.T) {
	t.Parallel()
	checks := as[schema.SingleNestedAttribute](t, Schema(context.Background()).Attributes["attributes"])
	found := map[string]schema.Attribute{}
	walkNested("attributes", checks.Attributes, func(path string, a schema.Attribute) { found[path] = a })

	for _, field := range requiredFields {
		a, ok := found["attributes."+field]
		switch {
		case !ok:
			t.Errorf("%s is not in the schema", field)
		case !a.IsOptional() || !a.IsComputed():
			t.Errorf("%s is not Optional+Computed, so it does not need checking here", field)
		}
	}
	if strings.Join(requiredFields, "") == "" {
		t.Error("requiredFields is empty")
	}
}
