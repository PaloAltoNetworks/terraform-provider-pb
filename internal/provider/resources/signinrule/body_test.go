// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/customtypes"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
)

// The payload is asserted as JSON rather than as a Go struct, because the
// mistakes worth catching are all mistakes in the encoding: a framework type
// left in the body marshals as its internal struct, an unconfigured attribute
// emitted as null instead of being omitted clears the field server-side, and a
// json tag that does not match the API's camelCase is silently dropped.

func TestBodyFromPlan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		plan func() gen.SignInRuleModel
		want string
	}{
		{
			// Nothing optional configured. Everything unset must be absent from
			// the payload, not present and null.
			name: "minimal",
			plan: func() gen.SignInRuleModel {
				return gen.SignInRuleModel{
					Name:        types.StringValue("rule"),
					Mode:        types.StringValue("active"),
					Action:      types.StringValue("block"),
					Description: types.StringNull(),
					Scope:       gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"rule","mode":"active","action":"block"}`,
		},
		{
			// An unknown is an attribute the practitioner did not configure. It
			// must be omitted, exactly like a null — sending it would fail to
			// marshal at best and clear the field at worst.
			name: "unknown optionals are omitted",
			plan: func() gen.SignInRuleModel {
				return gen.SignInRuleModel{
					Name:        types.StringValue("rule"),
					Mode:        types.StringValue("active"),
					Action:      types.StringValue("block"),
					Description: types.StringUnknown(),
					Scope:       gen.NewScopeValueUnknown(),
				}
			},
			want: `{"name":"rule","mode":"active","action":"block"}`,
		},
		{
			name: "description set",
			plan: func() gen.SignInRuleModel {
				return gen.SignInRuleModel{
					Name:        types.StringValue("rule"),
					Mode:        types.StringValue("active"),
					Action:      types.StringValue("block"),
					Description: types.StringValue("why"),
					Scope:       gen.NewScopeValueNull(),
				}
			},
			want: `{"name":"rule","mode":"active","action":"block","description":"why"}`,
		},
		{
			// is_any and an explicit list are the two shapes a scope dimension
			// takes; both must reach the wire with camelCase keys.
			name: "scope",
			plan: func() gen.SignInRuleModel {
				m := gen.SignInRuleModel{
					Name:        types.StringValue("rule"),
					Mode:        types.StringValue("active"),
					Action:      types.StringValue("block"),
					Description: types.StringNull(),
				}
				m.Scope = scopeValue(ctx, t, map[string]attr.Value{
					"users": nested(ctx, t, gen.ScopeValue{}.AttributeTypes(ctx), "users", map[string]attr.Value{
						"users":       types.SetNull(types.StringType),
						"user_groups": types.SetNull(types.StringType),
						"is_any":      types.BoolValue(true),
					}),
					"private_ips": nested(ctx, t, gen.ScopeValue{}.AttributeTypes(ctx), "private_ips", map[string]attr.Value{
						"private_ips": types.SetValueMust(customtypes.CidrBlockType{}, []attr.Value{customtypes.CidrBlockValue{StringValue: types.StringValue("10.0.0.0/8")}}),
						"is_any":      types.BoolNull(),
					}),
					"device_groups": types.ObjectNull(childTypes(ctx, "device_groups")),
					"locations":     types.ObjectNull(childTypes(ctx, "locations")),
					"public_ips":    types.ObjectNull(childTypes(ctx, "public_ips")),
				})
				return m
			},
			want: `{"name":"rule","mode":"active","action":"block","scope":{` +
				`"users":{"isAny":true},` +
				`"privateIps":{"privateIps":["10.0.0.0/8"]}}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var diags diag.Diagnostics
			body := BodyFromPlan(ctx, tc.plan(), &diags)
			fatalOn(t, diags)
			testkit.AssertBodyJSON(t, body, tc.want)
		})
	}
}

// Helpers for assembling generated values in tests.

func scopeValue(ctx context.Context, t *testing.T, attrs map[string]attr.Value) gen.ScopeValue {
	t.Helper()
	v, d := gen.NewScopeValue(gen.ScopeValue{}.AttributeTypes(ctx), attrs)
	fatalOn(t, d)
	return v
}

func childTypes(ctx context.Context, name string) map[string]attr.Type {
	return core.NestedAttrs(gen.ScopeValue{}.AttributeTypes(ctx), name)
}

func nested(_ context.Context, t *testing.T, parent map[string]attr.Type, name string, attrs map[string]attr.Value) attr.Value {
	t.Helper()
	v, d := types.ObjectValue(core.NestedAttrs(parent, name), attrs)
	fatalOn(t, d)
	return v
}

func fatalOn(t *testing.T, diags diag.Diagnostics) {
	t.Helper()
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
}
