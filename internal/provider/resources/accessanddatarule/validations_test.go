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

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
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

func loginControlTypes() map[string]attr.Type {
	return gen.LoginControlsValue{}.AttributeTypes(context.Background())
}

func dataControlTypes() map[string]attr.Type {
	return gen.DataControlsValue{}.AttributeTypes(context.Background())
}

func errorCount(diags diag.Diagnostics) int { return len(diags.Errors()) }

func TestValidateLoginControls(t *testing.T) {
	t.Parallel()
	attrTypes := loginControlTypes()

	cases := map[string]struct {
		loginControls basetypes.ObjectValue
		wantErrors    int
	}{
		"block omitted": {
			loginControls: types.ObjectNull(attrTypes),
		},
		"block unknown": {
			loginControls: types.ObjectUnknown(attrTypes),
		},
		"every control null": {
			loginControls: objectWith(t, attrTypes, nil),
			wantErrors:    1,
		},
		"one control configured": {
			loginControls: objectWith(t, attrTypes, map[string]attr.Value{
				"form_login": unknownOf(t, attrTypes["form_login"]),
			}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateLoginControls(tc.loginControls, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// An unknown control silences the check: it may yet resolve to a value, and
// rejecting it would fail a configuration that is valid.
func TestValidateLoginControlsAcceptsAnUnknownControl(t *testing.T) {
	t.Parallel()
	attrTypes := loginControlTypes()

	loginControls := objectWith(t, attrTypes, map[string]attr.Value{
		"social_login": unknownOf(t, attrTypes["social_login"]),
	})

	var diags diag.Diagnostics
	validateLoginControls(loginControls, &diags)

	if errorCount(diags) != 0 {
		t.Errorf("errors = %v, want none: an unknown control may yet be set", diags.Errors())
	}
}

func TestValidateDataControls(t *testing.T) {
	t.Parallel()
	attrTypes := dataControlTypes()

	cases := map[string]struct {
		dataControls basetypes.ObjectValue
		wantErrors   int
	}{
		"block omitted": {
			dataControls: types.ObjectNull(attrTypes),
		},
		"every control null": {
			dataControls: objectWith(t, attrTypes, nil),
			wantErrors:   1,
		},
		"one control configured": {
			dataControls: objectWith(t, attrTypes, map[string]attr.Value{
				"camera": unknownOf(t, attrTypes["camera"]),
			}),
		},
		"unknown control": {
			dataControls: objectWith(t, attrTypes, map[string]attr.Value{
				"clipboard": unknownOf(t, attrTypes["clipboard"]),
			}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateDataControls(tc.dataControls, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// dlp_profile_id selects a data profile for the controls to use; on its own it
// configures nothing. The API counts it the same way and rejects the block with
// its own message, so the check has to discount it.
func TestValidateDataControlsDiscountsDlpProfileId(t *testing.T) {
	t.Parallel()
	attrTypes := dataControlTypes()

	dataControls := objectWith(t, attrTypes, map[string]attr.Value{
		"dlp_profile_id": types.StringValue("11995009"),
	})

	var diags diag.Diagnostics
	validateDataControls(dataControls, &diags)

	if errorCount(diags) != 1 {
		t.Fatalf("errors = %v, want exactly one: dlp_profile_id alone configures no control", diags.Errors())
	}
}

func TestValidateDataControlsFileProtection(t *testing.T) {
	t.Parallel()
	dcTypes := dataControlTypes()
	fpTypes := gen.FileProtectionValue{}.AttributeTypes(context.Background())

	withFileProtection := func(fp basetypes.ObjectValue) basetypes.ObjectValue {
		return objectWith(t, dcTypes, map[string]attr.Value{"file_protection": fp})
	}

	t.Run("neither direction configured", func(t *testing.T) {
		t.Parallel()
		var diags diag.Diagnostics
		validateDataControls(withFileProtection(objectWith(t, fpTypes, nil)), &diags)

		if errorCount(diags) != 1 {
			t.Fatalf("errors = %v, want exactly one", diags.Errors())
		}
	})

	t.Run("one direction configured", func(t *testing.T) {
		t.Parallel()
		fp := objectWith(t, fpTypes, map[string]attr.Value{
			"file_download": unknownOf(t, fpTypes["file_download"]),
		})

		var diags diag.Diagnostics
		validateDataControls(withFileProtection(fp), &diags)

		if errorCount(diags) != 0 {
			t.Fatalf("errors = %v, want none", diags.Errors())
		}
	})
}

func TestValidateFileTypeFilter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fpTypes := gen.FileProtectionValue{}.AttributeTypes(ctx)
	dlTypes := gen.FileDownloadValue{}.AttributeTypes(ctx)
	filterTypes := gen.FileTypeFilterValue{}.AttributeTypes(ctx)

	fileProtectionWithFilter := func(filter attr.Value) basetypes.ObjectValue {
		download := objectWith(t, dlTypes, map[string]attr.Value{"file_type_filter": filter})
		return objectWith(t, fpTypes, map[string]attr.Value{"file_download": download})
	}

	cases := map[string]struct {
		filter     attr.Value
		wantErrors int
	}{
		"filter omitted": {
			filter: nullOf(t, dlTypes["file_type_filter"]),
		},
		"neither list named": {
			filter:     objectWith(t, filterTypes, nil),
			wantErrors: 1,
		},
		"predefined_types named": {
			filter: objectWith(t, filterTypes, map[string]attr.Value{
				"predefined_types": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("executable")}),
			}),
		},
		"custom_extensions named": {
			filter: objectWith(t, filterTypes, map[string]attr.Value{
				"custom_extensions": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("exe")}),
			}),
		},
		"one list unknown": {
			filter: objectWith(t, filterTypes, map[string]attr.Value{
				"custom_extensions": types.ListUnknown(types.StringType),
			}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFileTypeFilter(fileProtectionWithFilter(tc.filter), "file_download", &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateTenantConditions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	tcTypes := gen.TenantConditionsValue{}.AttributeTypes(ctx)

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
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateTenantConditions(applicationsWith(tc.tenantConditions), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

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

	t.Run("empty login_controls", func(t *testing.T) {
		t.Parallel()
		diags := run(t, map[string]tftypes.Value{"login_controls": emptyBlock(t, "login_controls")})

		if errorCount(diags) != 1 {
			t.Fatalf("errors = %v, want exactly one", diags.Errors())
		}
		if got := diags.Errors()[0].Summary(); got != "Empty login controls" {
			t.Errorf("summary = %q, want \"Empty login controls\"", got)
		}
	})

	t.Run("empty data_controls", func(t *testing.T) {
		t.Parallel()
		diags := run(t, map[string]tftypes.Value{"data_controls": emptyBlock(t, "data_controls")})

		if errorCount(diags) != 1 {
			t.Fatalf("errors = %v, want exactly one", diags.Errors())
		}
		if got := diags.Errors()[0].Summary(); got != "Empty data controls" {
			t.Errorf("summary = %q, want \"Empty data controls\"", got)
		}
	})

	// Proof the scope rules reach this resource: ValidateScope is shared with
	// pb_sign_in_rule, and until now only that resource called it.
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
		users["users"] = tftypes.NewValue(tftypes.List{ElementType: tftypes.String},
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
