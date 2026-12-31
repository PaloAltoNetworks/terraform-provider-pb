// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_security_rule"
)

// The payload is asserted as JSON rather than as a Go struct, because the
// mistakes worth catching are mistakes in the encoding: a framework type left
// in the body marshals as its internal struct, an unconfigured attribute
// emitted as null instead of omitted clears the field server-side, and a json
// tag that does not match the API's camelCase is silently dropped.

// controlsWith builds a controls value carrying only the named controls.
func controlsWith(t *testing.T, set map[string]attr.Value) gen.ControlsValue {
	t.Helper()
	ctx := context.Background()
	attrTypes := gen.ControlsValue{}.AttributeTypes(ctx)

	attrs := make(map[string]attr.Value, len(attrTypes))
	for name, typ := range attrTypes {
		v, err := typ.ValueFromTerraform(ctx, tftypesNull(t, typ))
		if err != nil {
			t.Fatalf("null %s: %s", name, err)
		}
		attrs[name] = v
	}
	for name, v := range set {
		if _, ok := attrTypes[name]; !ok {
			t.Fatalf("%s is not a control", name)
		}
		attrs[name] = v
	}

	out, d := gen.NewControlsValue(attrTypes, attrs)
	if d.HasError() {
		t.Fatalf("building controls: %v", d.Errors())
	}
	return out
}

// control builds one control object of the named control's own shape.
func control(t *testing.T, name string, set map[string]attr.Value) attr.Value {
	t.Helper()
	ctx := context.Background()
	typ, ok := gen.ControlsValue{}.AttributeTypes(ctx)[name].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("%s is not an object", name)
	}

	attrs := make(map[string]attr.Value, len(typ.AttrTypes))
	for n, at := range typ.AttrTypes {
		v, err := at.ValueFromTerraform(ctx, tftypesNull(t, at))
		if err != nil {
			t.Fatalf("null %s.%s: %s", name, n, err)
		}
		attrs[n] = v
	}
	for n, v := range set {
		attrs[n] = v
	}
	return types.ObjectValueMust(typ.AttrTypes, attrs)
}

func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		plan func() gen.SecurityRuleModel
		want string
	}{
		{
			// Nothing optional configured: everything unset must be absent from
			// the payload, not present and null.
			name: "minimal",
			plan: func() gen.SecurityRuleModel {
				return gen.SecurityRuleModel{
					Name:     types.StringValue("example"),
					Mode:     types.StringValue("disabled"),
					Controls: gen.NewControlsValueNull(),
					Scope:    gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled"}`,
		},
		{
			// An unknown is an attribute the practitioner did not configure. It
			// must be omitted, exactly like a null.
			name: "unknown optionals are omitted",
			plan: func() gen.SecurityRuleModel {
				return gen.SecurityRuleModel{
					Name:        types.StringValue("example"),
					Mode:        types.StringValue("disabled"),
					Description: types.StringUnknown(),
					Controls:    gen.NewControlsValueUnknown(),
					Scope:       gen.NewScopeValueUnknown(),
				}
			},
			want: `{"name":"example","mode":"disabled"}`,
		},
		{
			name: "description",
			plan: func() gen.SecurityRuleModel {
				return gen.SecurityRuleModel{
					Name:        types.StringValue("example"),
					Mode:        types.StringValue("active"),
					Description: types.StringValue("blocks casting"),
					Controls:    gen.NewControlsValueNull(),
					Scope:       gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"active","description":"blocks casting"}`,
		},
		{
			// One control, and only that control: the other 60 are null and
			// must not appear.
			name: "a single control",
			plan: func() gen.SecurityRuleModel {
				return gen.SecurityRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"cast": control(t, "cast", map[string]attr.Value{
							"action": types.StringValue("block"),
						}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{"cast":{"action":"block"}}}`,
		},
		{
			// A control whose json tag differs from the attribute name, and one
			// carrying a list. Both are where a bad tag shows up.
			name: "camelCase tags and a list",
			plan: func() gen.SecurityRuleModel {
				return gen.SecurityRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"allowed_printers": control(t, "allowed_printers", map[string]attr.Value{
							"action": types.StringValue("allowSpecific"),
							"allowed_printers": types.ListValueMust(types.StringType,
								[]attr.Value{types.StringValue("HP LaserJet")}),
						}),
						"basic_authentication_over_http": control(t, "basic_authentication_over_http",
							map[string]attr.Value{"action": types.StringValue("block")}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{` +
				`"allowedPrinters":{"action":"allowSpecific","allowedPrinters":["HP LaserJet"]},` +
				`"basicAuthenticationOverHttp":{"action":"block"}}}`,
		},
		{
			// The control and the two settings added with the November 2026 spec.
			name: "hardware backed keys, force https block bypass, session inactivity timeout",
			plan: func() gen.SecurityRuleModel {
				return gen.SecurityRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"hardware_backed_keys_protection": control(t, "hardware_backed_keys_protection",
							map[string]attr.Value{"action": types.StringValue("enable")}),
						"force_https": control(t, "force_https", map[string]attr.Value{
							"action":       types.StringValue("enable"),
							"block_bypass": types.BoolValue(true),
						}),
						"session_refresh": control(t, "session_refresh", map[string]attr.Value{
							"action":             types.StringValue("enable"),
							"inactivity_timeout": types.StringValue("15min"),
						}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{` +
				`"hardwareBackedKeysProtection":{"action":"enable"},` +
				`"forceHttps":{"action":"enable","blockBypass":true},` +
				`"sessionRefresh":{"action":"enable","inactivityTimeout":"15min"}}}`,
		},
		{
			// Under byDeviceType the API requires both per-type keys, and null means no limit.
			name: "byDeviceType sends an unset limit as null",
			plan: func() gen.SecurityRuleModel {
				return gen.SecurityRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"concurrent_number_of_devices": control(t, "concurrent_number_of_devices", map[string]attr.Value{
							"action":              types.StringValue("limited"),
							"limit_mode":          types.StringValue("byDeviceType"),
							"max_desktop_devices": types.Int64Value(2),
						}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{"concurrentNumberOfDevices":` +
				`{"action":"limited","limitMode":"byDeviceType","maxDesktopDevices":2,"maxMobileDevices":null}}}`,
		},
		{
			// The mirror: an omitempty on maxDesktopDevices would drop the key and the API would reject it.
			name: "byDeviceType sends an unset desktop limit as null",
			plan: func() gen.SecurityRuleModel {
				return gen.SecurityRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"concurrent_number_of_devices": control(t, "concurrent_number_of_devices", map[string]attr.Value{
							"action":             types.StringValue("limited"),
							"limit_mode":         types.StringValue("byDeviceType"),
							"max_mobile_devices": types.Int64Value(2),
						}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{"concurrentNumberOfDevices":` +
				`{"action":"limited","limitMode":"byDeviceType","maxDesktopDevices":null,"maxMobileDevices":2}}}`,
		},
		{
			name: "byTotalDevices omits the per-type limits",
			plan: func() gen.SecurityRuleModel {
				return gen.SecurityRuleModel{
					Name: types.StringValue("example"),
					Mode: types.StringValue("disabled"),
					Controls: controlsWith(t, map[string]attr.Value{
						"concurrent_number_of_devices": control(t, "concurrent_number_of_devices", map[string]attr.Value{
							"action":            types.StringValue("limited"),
							"limit_mode":        types.StringValue("byTotalDevices"),
							"max_total_devices": types.Int64Value(3),
						}),
					}),
					Scope: gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"example","mode":"disabled","controls":{"concurrentNumberOfDevices":` +
				`{"action":"limited","limitMode":"byTotalDevices","maxTotalDevices":3}}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var diags diag.Diagnostics
			body := BodyFromPlan(context.Background(), tc.plan(), &diags)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", diags)
			}
			testkit.AssertBodyJSON(t, body, tc.want)
		})
	}
}

// tftypesNull is the typed null for any attr.Type, including the custom types
// codegen emits.
func tftypesNull(t *testing.T, typ attr.Type) tftypes.Value {
	t.Helper()
	return tftypes.NewValue(typ.TerraformType(context.Background()), nil)
}
