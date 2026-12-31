// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/generated/resource_access_and_data_rule"
)

// nullOf builds a correctly typed null for any attr.Type, including the custom
// types codegen emits. Going through tftypes is what makes it general: a struct
// literal of a generated value type reads as null but carries no attribute
// types, and the validators ask for those.
func nullOf(t *testing.T, typ attr.Type) attr.Value {
	t.Helper()
	ctx := context.Background()
	v, err := typ.ValueFromTerraform(ctx, tftypes.NewValue(typ.TerraformType(ctx), nil))
	if err != nil {
		t.Fatalf("building a null %T: %s", typ, err)
	}
	return v
}

// unknownOf is nullOf's counterpart. Every validator has to stay quiet on an
// unknown, so each one is tested with it.
func unknownOf(t *testing.T, typ attr.Type) attr.Value {
	t.Helper()
	ctx := context.Background()
	v, err := typ.ValueFromTerraform(ctx, tftypes.NewValue(typ.TerraformType(ctx), tftypes.UnknownValue))
	if err != nil {
		t.Fatalf("building an unknown %T: %s", typ, err)
	}
	return v
}

// knownObject builds a block that is definitely present, every attribute inside
// it null. Presence is what the rules test, so the contents do not matter — and
// unlike unknownOf, this is a value no rule may read as "cannot tell yet".
func knownObject(t *testing.T, typ attr.Type) basetypes.ObjectValue {
	t.Helper()
	o, ok := typ.(basetypes.ObjectType)
	if !ok {
		t.Fatalf("%T is not an object type", typ)
	}
	return objectWith(t, o.AttrTypes, nil)
}

// objectWith builds an object of the given shape with every attribute null
// except the ones named.
func objectWith(t *testing.T, attrTypes map[string]attr.Type, set map[string]attr.Value) basetypes.ObjectValue {
	t.Helper()
	attrs := make(map[string]attr.Value, len(attrTypes))
	for name, typ := range attrTypes {
		attrs[name] = nullOf(t, typ)
	}
	for name, v := range set {
		if _, ok := attrTypes[name]; !ok {
			t.Fatalf("%s is not an attribute of the object under test", name)
		}
		attrs[name] = v
	}
	return types.ObjectValueMust(attrTypes, attrs)
}

func errorCount(diags diag.Diagnostics) int { return len(diags.Errors()) }

// The declarative half, exercised through the real entry point rather than by
// inspecting the returned validators: the point of the test is that the path
// expressions resolve against the actual schema, which only running them shows.
func TestConfigValidatorsRequireAnApplicationSegment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	schema := Schema(ctx)
	schemaType, ok := schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatalf("schema type is %T, want an object", schema.Type().TerraformType(ctx))
	}
	appsType, ok := schemaType.AttributeTypes["applications"].(tftypes.Object)
	if !ok {
		t.Fatalf("applications is %T, want an object", schemaType.AttributeTypes["applications"])
	}

	nullMembers := func(o tftypes.Object) map[string]tftypes.Value {
		m := make(map[string]tftypes.Value, len(o.AttributeTypes))
		for name, typ := range o.AttributeTypes {
			m[name] = tftypes.NewValue(typ, nil)
		}
		return m
	}

	config := func(applications tftypes.Value) tfsdk.Config {
		members := nullMembers(schemaType)
		members["applications"] = applications
		return tfsdk.Config{Schema: schema, Raw: tftypes.NewValue(schemaType, members)}
	}

	run := func(t *testing.T, cfg tfsdk.Config) diag.Diagnostics {
		t.Helper()
		var diags diag.Diagnostics
		for _, v := range (&Resource{}).ConfigValidators(ctx) {
			resp := &resource.ValidateConfigResponse{}
			v.ValidateResource(ctx, resource.ValidateConfigRequest{Config: cfg}, resp)
			diags.Append(resp.Diagnostics...)
		}
		return diags
	}

	t.Run("no segment configured", func(t *testing.T) {
		t.Parallel()
		diags := run(t, config(tftypes.NewValue(appsType, nullMembers(appsType))))

		if errorCount(diags) != 1 {
			t.Fatalf("errors = %v, want exactly one: applications names no segment", diags.Errors())
		}
	})

	t.Run("saas configured", func(t *testing.T) {
		t.Parallel()
		members := nullMembers(appsType)
		members["saas"] = tftypes.NewValue(appsType.AttributeTypes["saas"], tftypes.UnknownValue)

		if diags := run(t, config(tftypes.NewValue(appsType, members))); errorCount(diags) != 0 {
			t.Fatalf("errors = %v, want none", diags.Errors())
		}
	})

	// tenant_conditions is not a segment: a rule that narrows by tenant still has
	// to say which applications it applies to.
	t.Run("tenant_conditions alone is not a segment", func(t *testing.T) {
		t.Parallel()
		members := nullMembers(appsType)
		members["tenant_conditions"] = tftypes.NewValue(appsType.AttributeTypes["tenant_conditions"], tftypes.UnknownValue)

		if diags := run(t, config(tftypes.NewValue(appsType, members))); errorCount(diags) != 1 {
			t.Fatalf("errors = %v, want exactly one", diags.Errors())
		}
	})
}

func TestValidateTenantConditions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	tcTypes := gen.TenantConditionsValue{}.AttributeTypes(ctx)
	appsType, ok := tcTypes["apps"].(types.MapType)
	if !ok {
		t.Fatalf("apps is %T, not a map", tcTypes["apps"])
	}
	appConditionType := appsType.ElemType

	applicationsWith := func(tenantConditions attr.Value) basetypes.ObjectValue {
		return objectWith(t, appTypes, map[string]attr.Value{"tenant_conditions": tenantConditions})
	}

	cases := map[string]struct {
		tenantConditions attr.Value
		wantErrors       int
	}{
		"block omitted": {
			tenantConditions: nullOf(t, appTypes["tenant_conditions"]),
		},
		"every provider null": {
			tenantConditions: objectWith(t, tcTypes, nil),
			wantErrors:       1,
		},
		"one provider configured": {
			tenantConditions: objectWith(t, tcTypes, map[string]attr.Value{
				"google": unknownOf(t, tcTypes["google"]),
			}),
		},
		"only apps configured": {
			tenantConditions: objectWith(t, tcTypes, map[string]attr.Value{
				"apps": types.MapValueMust(appConditionType, map[string]attr.Value{
					"zoom": gen.NewAppsValueMust(gen.AppsValue{}.AttributeTypes(ctx), map[string]attr.Value{
						"domains": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("corp.zoom.us")}),
					}),
				}),
			}),
		},
		"apps unknown": {
			tenantConditions: objectWith(t, tcTypes, map[string]attr.Value{
				"apps": unknownOf(t, tcTypes["apps"]),
			}),
		},
		"apps empty": {
			tenantConditions: objectWith(t, tcTypes, map[string]attr.Value{
				"apps": types.MapValueMust(appConditionType, map[string]attr.Value{}),
			}),
			wantErrors: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateTenantConditions(context.Background(), applicationsWith(tc.tenantConditions), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// The helpers above are called directly, so nothing there exercises the wiring:
// reading the config, converting each generated value to an object, and
// dispatching. A failure in that chain would silently disable every rule.
func TestValidateConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	schema := Schema(ctx)
	schemaType, ok := schema.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		t.Fatalf("schema type is %T, want an object", schema.Type().TerraformType(ctx))
	}

	nullMembers := func(o tftypes.Object) map[string]tftypes.Value {
		m := make(map[string]tftypes.Value, len(o.AttributeTypes))
		for name, typ := range o.AttributeTypes {
			m[name] = tftypes.NewValue(typ, nil)
		}
		return m
	}

	// An object of the named attribute's own shape, present but configuring
	// nothing — the shape every "at least one of" rule rejects.
	emptyBlock := func(t *testing.T, name string) tftypes.Value {
		t.Helper()
		o, ok := schemaType.AttributeTypes[name].(tftypes.Object)
		if !ok {
			t.Fatalf("%s is %T, want an object", name, schemaType.AttributeTypes[name])
		}
		return tftypes.NewValue(o, nullMembers(o))
	}

	run := func(t *testing.T, overrides map[string]tftypes.Value) diag.Diagnostics {
		t.Helper()
		members := nullMembers(schemaType)
		for name, v := range overrides {
			members[name] = v
		}
		resp := &resource.ValidateConfigResponse{}
		(&Resource{}).ValidateConfig(ctx, resource.ValidateConfigRequest{
			Config: tfsdk.Config{Schema: schema, Raw: tftypes.NewValue(schemaType, members)},
		}, resp)
		return resp.Diagnostics
	}

	t.Run("everything omitted", func(t *testing.T) {
		t.Parallel()
		if diags := run(t, nil); errorCount(diags) != 0 {
			t.Fatalf("errors = %v, want none: an omitted block is not an empty one", diags.Errors())
		}
	})

	// Rule logic belongs to the server's dry run, so an empty controls block is
	// not rejected here: the plan fails with the server's message instead.
	for _, name := range []string{"login_controls", "data_controls"} {
		t.Run("empty "+name+" is left to the server", func(t *testing.T) {
			t.Parallel()
			if diags := run(t, map[string]tftypes.Value{name: emptyBlock(t, name)}); errorCount(diags) != 0 {
				t.Fatalf("errors = %v, want none", diags.Errors())
			}
		})
	}

	// Proof the scope rules reach this resource: ValidateScope is shared with
	// prismabrowser_sign_in_rule, and until now only that resource called it.
	t.Run("scope conflict reaches shared.ValidateScope", func(t *testing.T) {
		t.Parallel()
		scopeType, ok := schemaType.AttributeTypes["scope"].(tftypes.Object)
		if !ok {
			t.Fatalf("scope is %T, want an object", schemaType.AttributeTypes["scope"])
		}
		usersType, ok := scopeType.AttributeTypes["users"].(tftypes.Object)
		if !ok {
			t.Fatalf("scope.users is %T, want an object", scopeType.AttributeTypes["users"])
		}

		users := nullMembers(usersType)
		users["is_any"] = tftypes.NewValue(tftypes.Bool, true)
		users["users"] = tftypes.NewValue(tftypes.Set{ElementType: tftypes.String},
			[]tftypes.Value{tftypes.NewValue(tftypes.String, "0UR01KT760SEQG867237CP0YZEJYC")})

		scope := nullMembers(scopeType)
		scope["users"] = tftypes.NewValue(usersType, users)

		diags := run(t, map[string]tftypes.Value{"scope": tftypes.NewValue(scopeType, scope)})

		if errorCount(diags) != 1 {
			t.Fatalf("errors = %v, want exactly one", diags.Errors())
		}
		if got := diags.Errors()[0].Summary(); got != "Conflicting scope dimension" {
			t.Errorf("summary = %q, want \"Conflicting scope dimension\"", got)
		}
	})
}

// --- applications segments -------------------------------------------------

func TestValidateApplicationSegments(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	saasTypes := gen.SaasValue{}.AttributeTypes(ctx)

	saas := func(set map[string]attr.Value) basetypes.ObjectValue {
		return objectWith(t, appTypes, map[string]attr.Value{
			"saas": objectWith(t, saasTypes, set),
		})
	}
	specific := knownObject(t, saasTypes["specific"])

	cases := map[string]struct {
		applications basetypes.ObjectValue
		wantErrors   int
	}{
		"specific with a selection": {
			applications: saas(map[string]attr.Value{
				"access_mode": types.StringValue("specific"), "specific": specific,
			}),
		},
		"specific without a selection is left to the server": {
			applications: saas(map[string]attr.Value{"access_mode": types.StringValue("specific")}),
		},
		"any with a selection": {
			applications: saas(map[string]attr.Value{
				"access_mode": types.StringValue("any"), "specific": specific,
			}),
			wantErrors: 1,
		},
		"any without a selection": {
			applications: saas(map[string]attr.Value{"access_mode": types.StringValue("any")}),
		},
		"unknown access_mode settles nothing": {
			applications: saas(map[string]attr.Value{
				"access_mode": types.StringUnknown(), "specific": specific,
			}),
		},
		"unknown specific may yet be null": {
			applications: saas(map[string]attr.Value{
				"access_mode": types.StringValue("any"),
				"specific":    unknownOf(t, saasTypes["specific"]),
			}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateApplicationSegments(context.Background(), tc.applications, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateApplicationSegmentsEachSegment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	privateType, ok := appTypes["private"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("applications.private is not an object")
	}
	nonWebType, ok := appTypes["non_web"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("applications.non_web is not an object")
	}
	localDesktopType, ok := appTypes["local_desktop"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("applications.local_desktop is not an object")
	}
	groupsType, ok := appTypes["application_groups"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("applications.application_groups is not an object")
	}

	cases := map[string]struct {
		segment    string
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"private specific without a selection is left to the server": {
			segment: "private", set: map[string]attr.Value{"access_mode": types.StringValue("specific")},
		},
		"private specific with a selection is accepted": {
			segment: "private", set: map[string]attr.Value{
				"access_mode": types.StringValue("specific"), "specific": knownObject(t, privateType.AttrTypes["specific"]),
			},
		},
		"private any with a selection is rejected": {
			segment: "private", set: map[string]attr.Value{
				"access_mode": types.StringValue("any"), "specific": knownObject(t, privateType.AttrTypes["specific"]),
			},
			wantErrors: 1, summary: "Unused application selection",
		},
		"private any without a selection is accepted": {
			segment: "private", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
		},
		"non_web specific without a selection is left to the server": {
			segment: "non_web", set: map[string]attr.Value{"access_mode": types.StringValue("specific")},
		},
		"non_web specific with a selection is accepted": {
			segment: "non_web", set: map[string]attr.Value{
				"access_mode": types.StringValue("specific"), "specific": knownObject(t, nonWebType.AttrTypes["specific"]),
			},
		},
		"non_web any with a selection is rejected": {
			segment: "non_web", set: map[string]attr.Value{
				"access_mode": types.StringValue("any"), "specific": knownObject(t, nonWebType.AttrTypes["specific"]),
			},
			wantErrors: 1, summary: "Unused application selection",
		},
		"non_web any without a selection is accepted": {
			segment: "non_web", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
		},
		"local_desktop specific without a selection is left to the server": {
			segment: "local_desktop", set: map[string]attr.Value{"access_mode": types.StringValue("specific")},
		},
		"local_desktop specific with a selection is accepted": {
			segment: "local_desktop", set: map[string]attr.Value{
				"access_mode": types.StringValue("specific"), "specific": knownObject(t, localDesktopType.AttrTypes["specific"]),
			},
		},
		"local_desktop any with a selection is rejected": {
			segment: "local_desktop", set: map[string]attr.Value{
				"access_mode": types.StringValue("any"), "specific": knownObject(t, localDesktopType.AttrTypes["specific"]),
			},
			wantErrors: 1, summary: "Unused application selection",
		},
		"local_desktop any without a selection is accepted": {
			segment: "local_desktop", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
		},
		"application_groups specific without a selection is left to the server": {
			segment: "application_groups", set: map[string]attr.Value{"access_mode": types.StringValue("specific")},
		},
		"application_groups specific with a selection is accepted": {
			segment: "application_groups", set: map[string]attr.Value{
				"access_mode": types.StringValue("specific"), "specific": knownObject(t, groupsType.AttrTypes["specific"]),
			},
		},
		"application_groups any with a selection is rejected": {
			segment: "application_groups", set: map[string]attr.Value{
				"access_mode": types.StringValue("any"), "specific": knownObject(t, groupsType.AttrTypes["specific"]),
			},
			wantErrors: 1, summary: "Unused application selection",
		},
		"application_groups any without a selection is accepted": {
			segment: "application_groups", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			segmentType, ok := appTypes[tc.segment].(basetypes.ObjectType)
			if !ok {
				t.Fatalf("applications.%s is not an object", tc.segment)
			}
			var diags diag.Diagnostics
			validateApplicationSegments(ctx, objectWith(t, appTypes, map[string]attr.Value{
				tc.segment: objectWith(t, segmentType.AttrTypes, tc.set),
			}), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
			if tc.wantErrors > 0 {
				found := false
				for _, e := range diags.Errors() {
					if e.Summary() == tc.summary {
						found = true
					}
				}
				if !found {
					t.Fatalf("no error with summary %q among %v", tc.summary, diags.Errors())
				}
			}
		})
	}
}
