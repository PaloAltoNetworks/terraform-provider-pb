// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_device_group"
)

func bodyFrom(t *testing.T, plan gen.DeviceGroupModel) Body {
	t.Helper()
	var diags diag.Diagnostics
	body := BodyFromPlan(context.Background(), plan, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	return body
}

func laptops(attributes gen.AttributesValue) gen.DeviceGroupModel {
	return gen.DeviceGroupModel{
		Id:         types.StringUnknown(),
		Name:       types.StringValue("laptops"),
		Platform:   types.StringValue("Desktop Browser"),
		Attributes: attributes,
	}
}

// withCheckField replaces one field of one check, to put a value in the plan that JSON cannot express.
func withCheckField(t *testing.T, v gen.AttributesValue, check, field string, value attr.Value) gen.AttributesValue {
	t.Helper()
	ctx := context.Background()
	obj, d := v.ToObjectValue(ctx)
	if d.HasError() {
		t.Fatalf("attributes to object: %v", d)
	}
	checks := obj.Attributes()
	c, ok := checks[check].(types.Object)
	if !ok || c.IsNull() {
		t.Fatalf("%s is %T, want a configured object", check, checks[check])
	}
	fields := c.Attributes()
	fields[field] = value
	checks[check] = types.ObjectValueMust(c.AttributeTypes(ctx), fields)
	out, d := gen.NewAttributesValue(gen.AttributesValue{}.AttributeTypes(ctx), checks)
	if d.HasError() {
		t.Fatalf("building attributes value: %v", d)
	}
	return out
}

func TestBodyFromPlan_withoutAttributes(t *testing.T) {
	t.Parallel()

	for name, attributes := range map[string]gen.AttributesValue{
		"null":    gen.NewAttributesValueNull(),
		"unknown": gen.NewAttributesValueUnknown(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testkit.AssertBodyJSON(t, bodyFrom(t, laptops(attributes)), `{"name":"laptops","platform":"Desktop Browser"}`)
		})
	}
}

func TestBodyFromPlan_emptyAttributes(t *testing.T) {
	t.Parallel()

	testkit.AssertBodyJSON(t, bodyFrom(t, laptops(plannedAttributes(t, `{}`))),
		`{"name":"laptops","platform":"Desktop Browser","attributes":{}}`)
}

// The recorded groups together set every field AttributeObject defines, so each tfsdk-to-json path is exercised.
func TestBodyFromPlan_everyRecordedCheck(t *testing.T) {
	t.Parallel()

	for name, recorded := range map[string]string{
		"desktop":       recordedDesktopResponse,
		"desktop extra": recordedDesktopExtraResponse,
		"desktop basic": recordedDesktopBasicResponse,
		"mobile":        recordedMobileResponse,
		"mobile extra":  recordedMobileExtraResponse,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var raw struct {
				Attributes any `json:"attributes"`
			}
			if err := json.Unmarshal([]byte(recorded), &raw); err != nil {
				t.Fatalf("decoding raw: %v", err)
			}
			want, err := json.Marshal(map[string]any{
				"name":       "laptops",
				"platform":   "Desktop Browser",
				"attributes": dropEmptyLists(raw.Attributes),
			})
			if err != nil {
				t.Fatalf("encoding want: %v", err)
			}

			plan := laptops(plannedAttributes(t, recordedAttributesJSON(t, recorded)))
			testkit.AssertBodyJSON(t, bodyFrom(t, plan), string(want))
		})
	}
}

func TestBodyFromPlan_unconfiguredChecksAreOmitted(t *testing.T) {
	t.Parallel()

	plan := laptops(plannedAttributes(t, `{"firewall": {"enabled": true, "negate": false}}`))

	testkit.AssertBodyJSON(t, bodyFrom(t, plan),
		`{"name":"laptops","platform":"Desktop Browser","attributes":{"firewall":{"enabled":true,"negate":false}}}`)
}

// PUT replaces the whole group, and the API accepts enabled = false, so it is sent rather than dropped.
func TestBodyFromPlan_disabledCheckSentAsGiven(t *testing.T) {
	t.Parallel()

	plan := laptops(plannedAttributes(t, `{"screenLock": {"enabled": false, "negate": false}, "mobileScreenLock": {"enabled": false}}`))

	testkit.AssertBodyJSON(t, bodyFrom(t, plan),
		`{"name":"laptops","platform":"Desktop Browser","attributes":{"screenLock":{"enabled":false,"negate":false},"mobileScreenLock":{"enabled":false}}}`)
}

func TestBodyFromPlan_unknownNestedValuesAreOmitted(t *testing.T) {
	t.Parallel()

	attributes := plannedAttributes(t, `{"firewall": {"enabled": true, "negate": false, "anyVendor": true, "specificVendors": ["Agnitum Ltd."]}}`)
	attributes = withCheckField(t, attributes, "firewall", "any_vendor", types.BoolUnknown())
	attributes = withCheckField(t, attributes, "firewall", "specific_vendors", types.ListUnknown(types.StringType))

	testkit.AssertBodyJSON(t, bodyFrom(t, laptops(attributes)),
		`{"name":"laptops","platform":"Desktop Browser","attributes":{"firewall":{"enabled":true,"negate":false}}}`)
}
