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
					Positioning: gen.NewPositioningValueNull(),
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
					Positioning: gen.NewPositioningValueUnknown(),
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
					Positioning: gen.NewPositioningValueNull(),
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
					Positioning: gen.NewPositioningValueNull(),
				}
				m.Scope = scopeValue(ctx, t, map[string]attr.Value{
					"users": nested(ctx, t, gen.ScopeValue{}.AttributeTypes(ctx), "users", map[string]attr.Value{
						"users":       types.ListNull(types.StringType),
						"user_groups": types.ListNull(types.StringType),
						"is_any":      types.BoolValue(true),
					}),
					"private_ips": nested(ctx, t, gen.ScopeValue{}.AttributeTypes(ctx), "private_ips", map[string]attr.Value{
						"private_ips": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("10.0.0.0/8")}),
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
		{
			// positioning is write-only, so this is the only place it is ever
			// asserted against the wire.
			name: "positioning",
			plan: func() gen.SignInRuleModel {
				m := gen.SignInRuleModel{
					Name:        types.StringValue("rule"),
					Mode:        types.StringValue("active"),
					Action:      types.StringValue("block"),
					Description: types.StringNull(),
					Scope:       gen.NewScopeValueNull(),
				}
				// A generated NewXValue wants *plain* object values for its
				// nested attributes, not the generated wrapper type: passing a
				// TargetValue here fails with "Invalid PositioningValue
				// Attribute Type". core.NewObject exists to get this right.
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
				m.Positioning = positioning
				return m
			},
			want: `{"name":"rule","mode":"active","action":"block",` +
				`"positioning":{"target":{"position":"top"}}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var diags diag.Diagnostics
			body := definition{}.BodyFromPlan(ctx, tc.plan(), &diags)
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
