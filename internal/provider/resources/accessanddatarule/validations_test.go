// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"strings"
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
			validateLoginControls(context.Background(), tc.loginControls, &diags)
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
	validateLoginControls(context.Background(), loginControls, &diags)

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
			validateDataControls(context.Background(), tc.dataControls, &diags)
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
	validateDataControls(context.Background(), dataControls, &diags)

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
		validateDataControls(context.Background(), withFileProtection(objectWith(t, fpTypes, nil)), &diags)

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
		validateDataControls(context.Background(), withFileProtection(fp), &diags)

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
			validateFileDownloadTypeFilter(context.Background(), fileProtectionWithFilter(tc.filter), &diags)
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
			validateTenantConditions(context.Background(), applicationsWith(tc.tenantConditions), &diags)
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
		"specific without a selection": {
			applications: saas(map[string]attr.Value{"access_mode": types.StringValue("specific")}),
			wantErrors:   1,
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

func TestValidateApplicationSegmentsManualConnection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	nonWebTypes := gen.NonWebValue{}.AttributeTypes(ctx)

	nonWeb := func(mode string, manual attr.Value) basetypes.ObjectValue {
		return objectWith(t, appTypes, map[string]attr.Value{
			"non_web": objectWith(t, nonWebTypes, map[string]attr.Value{
				"access_mode": types.StringValue(mode), "allow_manual_connection": manual,
			}),
		})
	}

	cases := map[string]struct {
		applications basetypes.ObjectValue
		wantErrors   int
	}{
		"manual connection with no access":  {applications: nonWeb("none", types.BoolValue(true)), wantErrors: 1},
		"manual connection with any access": {applications: nonWeb("any", types.BoolValue(true))},
		"no manual connection":              {applications: nonWeb("none", types.BoolValue(false))},
		"unknown manual connection":         {applications: nonWeb("none", types.BoolUnknown())},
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

// --- access ----------------------------------------------------------------

func accessWith(t *testing.T, set map[string]attr.Value) basetypes.ObjectValue {
	t.Helper()
	return objectWith(t, gen.AccessValue{}.AttributeTypes(context.Background()), set)
}

func TestValidateAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	accessTypes := gen.AccessValue{}.AttributeTypes(ctx)
	redirectTypes := gen.EnforceRedirectValue{}.AttributeTypes(ctx)

	redirect := objectWith(t, redirectTypes, map[string]attr.Value{
		"url": types.StringValue("https://example.com"),
	})

	cases := map[string]struct {
		access     basetypes.ObjectValue
		wantErrors int
	}{
		"allow on its own": {
			access: accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")}),
		},
		"user_prompt without prompt": {
			access: accessWith(t, map[string]attr.Value{
				"action": types.StringValue("allow"), "user_prompt": knownObject(t, accessTypes["user_prompt"]),
			}),
			wantErrors: 1,
		},
		"custom_dialog_text without block": {
			access: accessWith(t, map[string]attr.Value{
				"action": types.StringValue("allow"), "custom_dialog_text": knownObject(t, accessTypes["custom_dialog_text"]),
			}),
			wantErrors: 1,
		},
		"redirect without a target": {
			access:     accessWith(t, map[string]attr.Value{"action": types.StringValue("redirect")}),
			wantErrors: 1,
		},
		"redirect with a target": {
			access: accessWith(t, map[string]attr.Value{
				"action": types.StringValue("redirect"), "enforce_redirect": redirect,
			}),
		},
		"target without redirect": {
			access: accessWith(t, map[string]attr.Value{
				"action": types.StringValue("allow"), "enforce_redirect": redirect,
			}),
			wantErrors: 1,
		},
		"authentication window without mfa": {
			access: accessWith(t, map[string]attr.Value{
				"action":                          types.StringValue("allow"),
				"authentication_duration_minutes": types.StringValue("60"),
			}),
			wantErrors: 1,
		},
		"authentication window with mfa": {
			access: accessWith(t, map[string]attr.Value{
				"action":                          types.StringValue("allow"),
				"mfa_required":                    types.BoolValue(true),
				"authentication_duration_minutes": types.StringValue("60"),
			}),
		},
		"unknown action settles nothing": {
			access: accessWith(t, map[string]attr.Value{
				"action": types.StringUnknown(), "custom_dialog_text": knownObject(t, accessTypes["custom_dialog_text"]),
			}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateAccess(context.Background(), tc.access, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// custom_label is an object, not a string: it carries the label's text and
// colour. Only its presence matters here.
func TestValidateAccessCustomLabel(t *testing.T) {
	t.Parallel()
	labelType := gen.AccessValue{}.AttributeTypes(context.Background())["custom_label"]
	set := knownObject(t, labelType)
	absent := nullOf(t, labelType)

	cases := map[string]struct {
		label      attr.Value
		customText attr.Value
		wantErrors int
	}{
		"custom with a label":    {types.StringValue("custom"), set, 0},
		"custom without a label": {types.StringValue("custom"), absent, 1},
		"policy with a label":    {types.StringValue("policy"), set, 1},
		"policy without a label": {types.StringValue("policy"), absent, 0},
		"unknown label":          {types.StringUnknown(), set, 0},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateAccess(context.Background(), accessWith(t, map[string]attr.Value{
				"action":            types.StringValue("allow"),
				"address_bar_label": tc.label,
				"custom_label":      tc.customText,
			}), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateAccessAutoRedirectToPrismaBrowser(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	browserTypes := gen.OpenInPrismaBrowserValue{}.AttributeTypes(ctx)

	access := func(redirect, auto attr.Value) basetypes.ObjectValue {
		return accessWith(t, map[string]attr.Value{
			"action": types.StringValue("allow"),
			"open_in_prisma_browser": objectWith(t, browserTypes, map[string]attr.Value{
				"redirect_to_prisma_browser":      redirect,
				"auto_redirect_to_prisma_browser": auto,
			}),
		})
	}

	cases := map[string]struct {
		access     basetypes.ObjectValue
		wantErrors int
	}{
		"auto without redirect": {access(types.BoolValue(false), types.BoolValue(true)), 1},
		"auto with redirect":    {access(types.BoolValue(true), types.BoolValue(true)), 0},
		"neither":               {access(types.BoolValue(false), types.BoolValue(false)), 0},
		"unknown redirect":      {access(types.BoolUnknown(), types.BoolValue(true)), 0},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateAccess(context.Background(), tc.access, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// --- tracking --------------------------------------------------------------

func trackingWith(t *testing.T, set map[string]attr.Value) basetypes.ObjectValue {
	t.Helper()
	return objectWith(t, gen.TrackingValue{}.AttributeTypes(context.Background()), set)
}

func TestValidateTracking(t *testing.T) {
	t.Parallel()
	allow := accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")})
	noControls := types.ObjectNull(dataControlTypes())

	cases := map[string]struct {
		tracking   basetypes.ObjectValue
		wantErrors int
	}{
		"logging off": {
			tracking: trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("off")}),
		},
		"session recording while off": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "session_recording": types.BoolValue(true),
			}),
			wantErrors: 1,
		},
		"query params while off": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "should_log_query_params": types.BoolValue(true),
			}),
			wantErrors: 1,
		},
		"query params while on": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("on"), "should_log_query_params": types.BoolValue(true),
			}),
		},
		"evidence type while on": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("on"), "evidence_type": types.StringValue("screenshot"),
			}),
			wantErrors: 1,
		},
		"evidence type while enhanced": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("enhanced"), "evidence_type": types.StringValue("screenshot"),
			}),
		},
		// anonymized is a level of its own; the API counts it as neither on nor enhanced.
		"query params while anonymized": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("anonymized"), "should_log_query_params": types.BoolValue(true),
			}),
			wantErrors: 1,
		},
		"unknown log level settles nothing": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringUnknown(), "should_log_query_params": types.BoolValue(true),
			}),
		},
		// Import writes what GET returns: false for every unused boolean.
		"read-back false booleans while off": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level":         types.StringValue("off"),
				"session_recording": types.BoolValue(false),
				"data_snippet":      types.BoolValue(false),
				"evidence_storage":  types.BoolValue(false),
			}),
		},
		"read-back false booleans while anonymized": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level":         types.StringValue("anonymized"),
				"session_recording": types.BoolValue(false),
				"data_snippet":      types.BoolValue(false),
				"evidence_storage":  types.BoolValue(false),
			}),
		},
		"query params false while off": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "should_log_query_params": types.BoolValue(false),
			}),
			wantErrors: 1,
		},
		"gen ai prompt false while off and without the control": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "should_log_gen_ai_prompt": types.BoolValue(false),
			}),
			wantErrors: 2,
		},
		"query params false while enhanced": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("enhanced"), "should_log_query_params": types.BoolValue(false),
			}),
			wantErrors: 1,
		},
		"query params true while enhanced": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("enhanced"), "should_log_query_params": types.BoolValue(true),
			}),
			wantErrors: 1,
		},
		"gen ai prompt true while off": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "should_log_gen_ai_prompt": types.BoolValue(true),
			}),
			wantErrors: 2, // unused while off, and no gen_aiprompt control
		},
		"evidence storage true while off": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "evidence_storage": types.BoolValue(true),
			}),
			wantErrors: 2, // unused while off, and no data profile
		},
		"data snippet true while off": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "data_snippet": types.BoolValue(true),
			}),
			wantErrors: 2, // unused while off, and no data profile
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateTracking(context.Background(), tc.tracking, noControls, allow, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// should_log_gen_ai_prompt logs what the gen_aiprompt control inspects, so it
// reaches outside the tracking block for its answer.
func TestValidateTrackingNeedsGenAiPromptControl(t *testing.T) {
	t.Parallel()
	dcTypes := dataControlTypes()
	allow := accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")})
	tracking := trackingWith(t, map[string]attr.Value{
		"log_level": types.StringValue("on"), "should_log_gen_ai_prompt": types.BoolValue(true),
	})

	cases := map[string]struct {
		dataControls basetypes.ObjectValue
		wantErrors   int
	}{
		"no data controls at all":     {types.ObjectNull(dcTypes), 1},
		"data controls without it":    {objectWith(t, dcTypes, map[string]attr.Value{"camera": knownObject(t, dcTypes["camera"])}), 1},
		"gen_aiprompt configured":     {objectWith(t, dcTypes, map[string]attr.Value{"gen_aiprompt": knownObject(t, dcTypes["gen_aiprompt"])}), 0},
		"data controls not yet known": {types.ObjectUnknown(dcTypes), 0},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateTracking(context.Background(), tracking, tc.dataControls, allow, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// anonymized is a log level of its own. The API counts it as neither on nor
// enhanced, so a setting that needs one of those is still unused under it.
func TestValidateTrackingAnonymizedIsNotOn(t *testing.T) {
	t.Parallel()
	dcTypes := dataControlTypes()
	withControl := objectWith(t, dcTypes, map[string]attr.Value{
		"gen_aiprompt": knownObject(t, dcTypes["gen_aiprompt"]),
	})
	allow := accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")})

	for level, wantErrors := range map[string]int{
		"on": 0, "enhanced": 0, "anonymized": 1, "off": 1,
	} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			tracking := trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue(level), "should_log_gen_ai_prompt": types.BoolValue(true),
			})

			var diags diag.Diagnostics
			validateTracking(context.Background(), tracking, withControl, allow, &diags)

			if got := errorCount(diags); got != wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, wantErrors, diags.Errors())
			}
		})
	}
}

// data_snippet and evidence_storage record matched content, so they need
// something scanning for it and a request that was not blocked outright.
func TestValidateTrackingContentScanning(t *testing.T) {
	t.Parallel()
	dcTypes := dataControlTypes()
	withProfile := objectWith(t, dcTypes, map[string]attr.Value{
		"dlp_profile_id": types.StringValue("11995009"),
	})
	cases := map[string]struct {
		dataControls basetypes.ObjectValue
		action       string
		logLevel     string
		wantErrors   int
	}{
		"profile and allow":   {withProfile, "allow", "on", 0},
		"profile but blocked": {withProfile, "block", "on", 1},
		"no profile":          {objectWith(t, dcTypes, nil), "allow", "on", 1},
		"no profile, blocked": {objectWith(t, dcTypes, nil), "block", "on", 2},
		// Recording a snippet is a form of logging, so it needs a level that logs.
		"profile and allow, but logging off":     {withProfile, "allow", "off", 1},
		"profile and allow, but only anonymized": {withProfile, "allow", "anonymized", 1},
		"profile and allow, enhanced":            {withProfile, "allow", "enhanced", 0},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			access := accessWith(t, map[string]attr.Value{"action": types.StringValue(tc.action)})
			tracking := trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue(tc.logLevel), "data_snippet": types.BoolValue(true),
			})
			var diags diag.Diagnostics
			validateTracking(context.Background(), tracking, tc.dataControls, access, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// --- pre-login -------------------------------------------------------------

// Each test below varies one of validatePrelogin's inputs and passes the minimal
// accepted rule (saas any, allow, no logging) for the rest.

func TestValidatePreloginMode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	unauthenticated := types.StringValue("unauthenticated")
	baseScope := types.ObjectNull(gen.ScopeValue{}.AttributeTypes(ctx))
	baseApplications := objectWith(t, gen.ApplicationsValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"saas": objectWith(t, gen.SaasValue{}.AttributeTypes(ctx), map[string]attr.Value{
			"access_mode": types.StringValue("any"),
		}),
	})
	baseAccess := accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")})
	baseLoginControls := types.ObjectNull(loginControlTypes())
	baseDataControls := types.ObjectNull(dataControlTypes())
	baseTracking := trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("off")})

	cases := map[string]struct {
		mode       basetypes.StringValue
		wantErrors int
	}{
		"the minimal rule":      {mode: types.StringValue("active")},
		"monitor mode":          {mode: types.StringValue("monitor"), wantErrors: 1},
		"disabled mode is fine": {mode: types.StringValue("disabled")},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePrelogin(ctx, unauthenticated, tc.mode, baseScope, baseApplications, baseAccess,
				baseLoginControls, baseDataControls, baseTracking, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidatePreloginScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	unauthenticated := types.StringValue("unauthenticated")
	baseMode := types.StringValue("active")
	baseApplications := objectWith(t, gen.ApplicationsValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"saas": objectWith(t, gen.SaasValue{}.AttributeTypes(ctx), map[string]attr.Value{
			"access_mode": types.StringValue("any"),
		}),
	})
	baseAccess := accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")})
	baseLoginControls := types.ObjectNull(loginControlTypes())
	baseDataControls := types.ObjectNull(dataControlTypes())
	baseTracking := trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("off")})
	scopeTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	usersTypes := gen.UsersValue{}.AttributeTypes(ctx)

	cases := map[string]struct {
		scope      basetypes.ObjectValue
		wantErrors int
	}{
		"with a scope": {
			scope: objectWith(t, scopeTypes, map[string]attr.Value{
				"users": objectWith(t, usersTypes, map[string]attr.Value{
					"users": types.SetValueMust(types.StringType,
						[]attr.Value{types.StringValue("0UR01KT760SEQG867237CP0YZEJYC")}),
				}),
			}),
			wantErrors: 1,
		},
		"an all-any scope is not a scope": {
			scope: objectWith(t, scopeTypes, map[string]attr.Value{
				"users": objectWith(t, usersTypes, map[string]attr.Value{
					"is_any": types.BoolValue(true),
					"users":  types.SetValueMust(types.StringType, nil),
				}),
			}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePrelogin(ctx, unauthenticated, baseMode, tc.scope, baseApplications, baseAccess,
				baseLoginControls, baseDataControls, baseTracking, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidatePreloginRuleApplications(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	unauthenticated := types.StringValue("unauthenticated")
	baseMode := types.StringValue("active")
	baseScope := types.ObjectNull(gen.ScopeValue{}.AttributeTypes(ctx))
	baseAccess := accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")})
	baseLoginControls := types.ObjectNull(loginControlTypes())
	baseDataControls := types.ObjectNull(dataControlTypes())
	baseTracking := trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("off")})
	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	saasTypes := gen.SaasValue{}.AttributeTypes(ctx)
	privateTypes := gen.PrivateValue{}.AttributeTypes(ctx)

	cases := map[string]struct {
		applications basetypes.ObjectValue
		wantErrors   int
	}{
		"a private application": {
			applications: objectWith(t, appTypes, map[string]attr.Value{
				"saas":    objectWith(t, saasTypes, map[string]attr.Value{"access_mode": types.StringValue("any")}),
				"private": objectWith(t, privateTypes, map[string]attr.Value{"access_mode": types.StringValue("any")}),
			}),
			wantErrors: 1,
		},
		"no saas and no groups": {
			applications: objectWith(t, appTypes, map[string]attr.Value{
				"saas": objectWith(t, saasTypes, map[string]attr.Value{"access_mode": types.StringValue("none")}),
			}),
			wantErrors: 1,
		},
		"tenant conditions": {
			applications: objectWith(t, appTypes, map[string]attr.Value{
				"saas":              objectWith(t, saasTypes, map[string]attr.Value{"access_mode": types.StringValue("any")}),
				"tenant_conditions": knownObject(t, appTypes["tenant_conditions"]),
			}),
			wantErrors: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePrelogin(ctx, unauthenticated, baseMode, baseScope, tc.applications, baseAccess,
				baseLoginControls, baseDataControls, baseTracking, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidatePreloginRuleAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	unauthenticated := types.StringValue("unauthenticated")
	baseMode := types.StringValue("active")
	baseScope := types.ObjectNull(gen.ScopeValue{}.AttributeTypes(ctx))
	baseApplications := objectWith(t, gen.ApplicationsValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"saas": objectWith(t, gen.SaasValue{}.AttributeTypes(ctx), map[string]attr.Value{
			"access_mode": types.StringValue("any"),
		}),
	})
	baseLoginControls := types.ObjectNull(loginControlTypes())
	baseDataControls := types.ObjectNull(dataControlTypes())
	baseTracking := trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("off")})

	cases := map[string]struct {
		access     basetypes.ObjectValue
		wantErrors int
	}{
		"a prompt action": {
			access:     accessWith(t, map[string]attr.Value{"action": types.StringValue("prompt")}),
			wantErrors: 1,
		},
		"mfa required": {
			access: accessWith(t, map[string]attr.Value{
				"action": types.StringValue("allow"), "mfa_required": types.BoolValue(true),
			}),
			wantErrors: 1,
		},
		"mfa_required false is the schema default, not a violation": {
			access: accessWith(t, map[string]attr.Value{
				"action": types.StringValue("allow"), "mfa_required": types.BoolValue(false),
			}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePrelogin(ctx, unauthenticated, baseMode, baseScope, baseApplications, tc.access,
				baseLoginControls, baseDataControls, baseTracking, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidatePreloginRuleControls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	unauthenticated := types.StringValue("unauthenticated")
	baseMode := types.StringValue("active")
	baseScope := types.ObjectNull(gen.ScopeValue{}.AttributeTypes(ctx))
	baseApplications := objectWith(t, gen.ApplicationsValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"saas": objectWith(t, gen.SaasValue{}.AttributeTypes(ctx), map[string]attr.Value{
			"access_mode": types.StringValue("any"),
		}),
	})
	baseAccess := accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")})
	baseTracking := trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("off")})

	cases := map[string]struct {
		loginControls basetypes.ObjectValue
		dataControls  basetypes.ObjectValue
		wantErrors    int
	}{
		"login controls": {
			loginControls: objectWith(t, loginControlTypes(), nil),
			dataControls:  types.ObjectNull(dataControlTypes()),
			wantErrors:    1,
		},
		"data controls": {
			loginControls: types.ObjectNull(loginControlTypes()),
			dataControls:  objectWith(t, dataControlTypes(), nil),
			wantErrors:    1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePrelogin(ctx, unauthenticated, baseMode, baseScope, baseApplications, baseAccess,
				tc.loginControls, tc.dataControls, baseTracking, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidatePreloginRuleTracking(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	unauthenticated := types.StringValue("unauthenticated")
	baseMode := types.StringValue("active")
	baseScope := types.ObjectNull(gen.ScopeValue{}.AttributeTypes(ctx))
	baseApplications := objectWith(t, gen.ApplicationsValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"saas": objectWith(t, gen.SaasValue{}.AttributeTypes(ctx), map[string]attr.Value{
			"access_mode": types.StringValue("any"),
		}),
	})
	baseAccess := accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")})
	baseLoginControls := types.ObjectNull(loginControlTypes())
	baseDataControls := types.ObjectNull(dataControlTypes())

	cases := map[string]struct {
		tracking   basetypes.ObjectValue
		wantErrors int
	}{
		"logging on": {
			tracking:   trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("on")}),
			wantErrors: 1,
		},
		"session recording": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "session_recording": types.BoolValue(true),
			}),
			wantErrors: 1,
		},
		"a false session_recording round-trips from GET": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "session_recording": types.BoolValue(false),
			}),
		},
		"another tracking field": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "should_log_query_params": types.BoolValue(true),
			}),
			wantErrors: 1,
		},
		"a string tracking field": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "evidence_type": types.StringValue("screenshot"),
			}),
			wantErrors: 1,
		},
		// GET returns these as false for a pre-login rule, so import has to accept them.
		"tracking as read back": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level":         types.StringValue("off"),
				"session_recording": types.BoolValue(false),
			}),
		},
		"data_snippet false": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "data_snippet": types.BoolValue(false),
			}),
			wantErrors: 1,
		},
		"data_snippet true": {
			tracking: trackingWith(t, map[string]attr.Value{
				"log_level": types.StringValue("off"), "data_snippet": types.BoolValue(true),
			}),
			wantErrors: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePrelogin(ctx, unauthenticated, baseMode, baseScope, baseApplications, baseAccess,
				baseLoginControls, baseDataControls, tc.tracking, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// Nothing in the matrix applies to an authenticated rule, which is every rule
// that does not opt in.
func TestValidatePreloginIgnoresAuthenticatedRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mode := types.StringValue("monitor")
	scope := types.ObjectNull(gen.ScopeValue{}.AttributeTypes(ctx))
	applications := objectWith(t, gen.ApplicationsValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"saas": objectWith(t, gen.SaasValue{}.AttributeTypes(ctx), map[string]attr.Value{
			"access_mode": types.StringValue("any"),
		}),
	})
	access := accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")})
	loginControls := objectWith(t, loginControlTypes(), nil)
	dataControls := types.ObjectNull(dataControlTypes())
	tracking := trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("enhanced")})

	for name, state := range map[string]basetypes.StringValue{
		"authenticated": types.StringValue("authenticated"),
		"omitted":       types.StringNull(),
		"not yet known": types.StringUnknown(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePrelogin(ctx, state, mode, scope, applications, access,
				loginControls, dataControls, tracking, &diags)
			if errorCount(diags) != 0 {
				t.Fatalf("errors = %v, want none", diags.Errors())
			}
		})
	}
}

// --- login controls --------------------------------------------------------

// loginControlsWith builds a login_controls block holding one control.
func loginControlsWith(t *testing.T, name string, set map[string]attr.Value) basetypes.ObjectValue {
	t.Helper()
	lcTypes := loginControlTypes()
	control, ok := lcTypes[name].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("login_controls.%s is %T, want an object", name, lcTypes[name])
	}
	return objectWith(t, lcTypes, map[string]attr.Value{name: objectWith(t, control.AttrTypes, set)})
}

// loginControlTypesFor returns one login control's attribute types.
func loginControlTypesFor(t *testing.T, name string) map[string]attr.Type {
	t.Helper()
	o, ok := loginControlTypes()[name].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("login_controls.%s is not an object", name)
	}
	return o.AttrTypes
}

func strings1(values ...string) basetypes.ListValue {
	out := make([]attr.Value, 0, len(values))
	for _, v := range values {
		out = append(out, types.StringValue(v))
	}
	return types.ListValueMust(types.StringType, out)
}

func TestValidateFormLogin(t *testing.T) {
	t.Parallel()
	attrTypes := loginControlTypesFor(t, "form_login")
	dialog := knownObject(t, attrTypes["custom_dialog_text"])
	prompt := knownObject(t, attrTypes["user_prompt"])

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"allowAll on its own": {set: map[string]attr.Value{"action": types.StringValue("allowAll")}},
		"specific with domains": {set: map[string]attr.Value{
			"action": types.StringValue("allowSpecificDomains"), "domains": strings1("@company.com"),
		}},
		"specific without domains": {
			set:        map[string]attr.Value{"action": types.StringValue("blockSpecificDomains")},
			wantErrors: 1,
		},
		"allowAll with domains": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowAll"), "domains": strings1("@company.com"),
			},
			wantErrors: 1,
		},
		"allowAll with a dialog": {
			set:        map[string]attr.Value{"action": types.StringValue("allowAll"), "custom_dialog_text": dialog},
			wantErrors: 1,
		},
		"allowAll with a prompt": {
			set:        map[string]attr.Value{"action": types.StringValue("allowAll"), "user_prompt": prompt},
			wantErrors: 1,
		},
		"blockAll with mfa": {
			set:        map[string]attr.Value{"action": types.StringValue("blockAll"), "mfa_required": types.BoolValue(true)},
			wantErrors: 1,
		},
		"blockAll with account protection": {
			set:        map[string]attr.Value{"action": types.StringValue("blockAll"), "account_protection": types.BoolValue(true)},
			wantErrors: 1,
		},
		"shared without account protection": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowAll"), "shared_account_protection": types.BoolValue(true),
			},
			wantErrors: 1,
		},
		"shared with account protection": {
			set: map[string]attr.Value{
				"action":             types.StringValue("allowAll"),
				"account_protection": types.BoolValue(true), "shared_account_protection": types.BoolValue(true),
			},
		},
		"unknown action settles nothing": {
			set: map[string]attr.Value{"action": types.StringUnknown(), "domains": strings1("@company.com")},
		},
		// The list may yet resolve to entries, so requiring them now would fail a
		// configuration that is valid.
		"unknown domains under a specific action": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowSpecificDomains"), "domains": types.ListUnknown(types.StringType),
			},
		},
		"unknown domains under allowAll": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowAll"), "domains": types.ListUnknown(types.StringType),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFormLogin(context.Background(), loginControlsWith(t, "form_login", tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateIdpLogin(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"allowSpecific with providers": {set: map[string]attr.Value{
			"action": types.StringValue("allowSpecific"), "providers": strings1("okta.com"),
		}},
		"allowSpecific without providers": {
			set:        map[string]attr.Value{"action": types.StringValue("allowSpecific")},
			wantErrors: 1,
		},
		"allowAll with providers": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowAll"), "providers": strings1("okta.com"),
			},
			wantErrors: 1,
		},
		// Compared after trimming and lowercasing, which uniqueItems would miss.
		"duplicate after normalization": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowSpecific"), "providers": strings1("Okta.com", " okta.com "),
			},
			wantErrors: 1,
		},
		"distinct providers": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowSpecific"), "providers": strings1("okta.com", "auth0.com"),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateIdpLogin(context.Background(), loginControlsWith(t, "idp_login", tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateSocialLogin(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"blockSpecific with providers": {set: map[string]attr.Value{
			"action": types.StringValue("blockSpecific"), "providers": strings1("facebook"),
		}},
		"blockSpecific without providers": {
			set:        map[string]attr.Value{"action": types.StringValue("blockSpecific")},
			wantErrors: 1,
		},
		"allowAll with providers": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowAll"), "providers": strings1("facebook"),
			},
			wantErrors: 1,
		},
		"google domains without google": {
			set: map[string]attr.Value{
				"action": types.StringValue("blockSpecific"), "providers": strings1("facebook"),
				"google_allowed_domains": strings1("@company.com"),
			},
			wantErrors: 1,
		},
		"google domains with google": {
			set: map[string]attr.Value{
				"action": types.StringValue("blockSpecific"), "providers": strings1("google"),
				"google_allowed_domains": strings1("@company.com"),
			},
		},
		"google domain missing the @": {
			set: map[string]attr.Value{
				"action": types.StringValue("blockSpecific"), "providers": strings1("google"),
				"google_allowed_domains": strings1("company.com"),
			},
			wantErrors: 1,
		},
		"blockSpecific with mfa": {
			set: map[string]attr.Value{
				"action": types.StringValue("blockSpecific"), "providers": strings1("facebook"),
				"mfa_required": types.BoolValue(true),
			},
			wantErrors: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateSocialLogin(context.Background(), loginControlsWith(t, "social_login", tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidatePasskeyLogin(t *testing.T) {
	t.Parallel()
	attrTypes := loginControlTypesFor(t, "passkey_login")

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"allow on its own": {set: map[string]attr.Value{"action": types.StringValue("allow")}},
		"block with mfa": {
			set:        map[string]attr.Value{"action": types.StringValue("block"), "mfa_required": types.BoolValue(true)},
			wantErrors: 1,
		},
		"allow with a prompt": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"), "user_prompt": knownObject(t, attrTypes["user_prompt"]),
			},
			wantErrors: 1,
		},
		"allow with a dialog": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"), "custom_dialog_text": knownObject(t, attrTypes["custom_dialog_text"]),
			},
			wantErrors: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePasskeyLogin(context.Background(), loginControlsWith(t, "passkey_login", tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// A login prompt cannot hold the "0" window a data control can. The two share
// one enum, so nothing but this rule keeps them apart.
func TestValidateLoginUserPromptRejectsZero(t *testing.T) {
	t.Parallel()
	attrTypes := loginControlTypesFor(t, "form_login")
	promptType, ok := attrTypes["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("user_prompt is not an object")
	}

	prompt := func(mode, duration string) attr.Value {
		set := map[string]attr.Value{"mode": types.StringValue(mode)}
		if duration != "" {
			set["duration_minutes"] = types.StringValue(duration)
		}
		return objectWith(t, promptType.AttrTypes, set)
	}

	cases := map[string]struct {
		prompt     attr.Value
		wantErrors int
	}{
		"ten minutes":         {prompt("adminApproval", "10"), 0},
		"zero":                {prompt("adminApproval", "0"), 1},
		"no duration":         {prompt("adminApproval", ""), 0},
		"duration while none": {prompt("none", "60"), 1},
		"zero while none":     {prompt("none", "0"), 2},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFormLogin(context.Background(), loginControlsWith(t, "form_login", map[string]attr.Value{
				"action": types.StringValue("allowAll"), "user_prompt": tc.prompt,
			}), &diags)
			if got := errorCount(diags); got != tc.wantErrors+1 { // +1: a prompt under allowAll is itself unused
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors+1, diags.Errors())
			}
		})
	}
}

// --- data controls ---------------------------------------------------------

// dataControlsWith builds a data_controls block holding one control.
func dataControlsWith(t *testing.T, name string, set map[string]attr.Value) basetypes.ObjectValue {
	t.Helper()
	dcTypes := dataControlTypes()
	control, ok := dcTypes[name].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("data_controls.%s is %T, want an object", name, dcTypes[name])
	}
	return objectWith(t, dcTypes, map[string]attr.Value{name: objectWith(t, control.AttrTypes, set)})
}

func dataControlTypesFor(t *testing.T, name string) map[string]attr.Type {
	t.Helper()
	o, ok := dataControlTypes()[name].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("data_controls.%s is not an object", name)
	}
	return o.AttrTypes
}

func TestValidateClipboard(t *testing.T) {
	t.Parallel()
	clipTypes := dataControlTypesFor(t, "clipboard")
	sideType, ok := clipTypes["data_out"].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("data_out is not an object")
	}

	side := func(set map[string]attr.Value) attr.Value { return objectWith(t, sideType.AttrTypes, set) }
	active := func(action string) attr.Value {
		return side(map[string]attr.Value{"active": types.BoolValue(true), "action": types.StringValue(action)})
	}

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"one direction active": {set: map[string]attr.Value{"data_out": active("block")}},
		"both inactive": {
			set: map[string]attr.Value{
				"data_out": side(map[string]attr.Value{"active": types.BoolValue(false)}),
				"data_in":  side(map[string]attr.Value{"active": types.BoolValue(false)}),
			},
			wantErrors: 1,
		},
		"inactive but configured": {
			set: map[string]attr.Value{
				"data_out": side(map[string]attr.Value{
					"active": types.BoolValue(false), "action": types.StringValue("block"),
				}),
			},
			wantErrors: 2, // the stray action, and nothing active
		},
		"active without an action": {
			set:        map[string]attr.Value{"data_out": side(map[string]attr.Value{"active": types.BoolValue(true)})},
			wantErrors: 1,
		},
		"exclude_omnibox under allow": {
			set: map[string]attr.Value{"data_out": side(map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("allow"),
				"exclude_omnibox": types.BoolValue(true),
			})},
			wantErrors: 1,
		},
		"exclude_omnibox false under allow": {
			set: map[string]attr.Value{"data_out": side(map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("allow"),
				"exclude_omnibox": types.BoolValue(false),
			})},
			wantErrors: 1,
		},
		"exclude_omnibox false while inactive": {
			set: map[string]attr.Value{
				"data_out": active("block"),
				"data_in": side(map[string]attr.Value{
					"active": types.BoolValue(false), "exclude_omnibox": types.BoolValue(false),
				}),
			},
			wantErrors: 1,
		},
		"exclude_omnibox true while inactive": {
			set: map[string]attr.Value{
				"data_out": active("block"),
				"data_in": side(map[string]attr.Value{
					"active": types.BoolValue(false), "exclude_omnibox": types.BoolValue(true),
				}),
			},
			wantErrors: 1,
		},
		"exclude_omnibox under block": {
			set: map[string]attr.Value{"data_out": side(map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("block"),
				"exclude_omnibox": types.BoolValue(true),
			})},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateClipboard(context.Background(), dataControlsWith(t, "clipboard", tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// The prompt rule is direction-asymmetric: a blocked copy-out can be bypassed,
// and an allowed paste-in can be warned about. Getting it backwards is the
// mistake this catches.
func TestValidateClipboardPromptDirection(t *testing.T) {
	t.Parallel()
	clipTypes := dataControlTypesFor(t, "clipboard")
	sideType, ok := clipTypes["data_out"].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("data_out is not an object")
	}
	promptType, ok := sideType.AttrTypes["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("user_prompt is not an object")
	}
	prompt := objectWith(t, promptType.AttrTypes, map[string]attr.Value{
		"mode": types.StringValue("adminApproval"),
	})

	side := func(action string) attr.Value {
		return objectWith(t, sideType.AttrTypes, map[string]attr.Value{
			"active": types.BoolValue(true), "action": types.StringValue(action), "user_prompt": prompt,
		})
	}

	cases := map[string]struct {
		direction, action string
		wantErrors        int
	}{
		"data_out block": {"data_out", "block", 0},
		"data_out allow": {"data_out", "allow", 1},
		"data_in allow":  {"data_in", "allow", 0},
		"data_in block":  {"data_in", "block", 1},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateClipboard(context.Background(), dataControlsWith(t, "clipboard", map[string]attr.Value{
				tc.direction: side(tc.action),
			}), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateMaliciousFileProtection(t *testing.T) {
	t.Parallel()
	enabled := func(extra map[string]attr.Value) map[string]attr.Value {
		set := map[string]attr.Value{
			"action": types.StringValue("enable"), "detection_action": types.StringValue("prevent"),
			"provider": types.StringValue("advancedWildFire"), "scan_downloads": types.BoolValue(true),
		}
		for k, v := range extra {
			set[k] = v
		}
		return set
	}

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"a working configuration": {set: enabled(nil)},
		"disabled but configured": {
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "provider": types.StringValue("advancedWildFire"),
			},
			wantErrors: 1,
		},
		"enabled without a detection action": {
			set: map[string]attr.Value{
				"action": types.StringValue("enable"), "provider": types.StringValue("advancedWildFire"),
				"scan_downloads": types.BoolValue(true),
			},
			wantErrors: 1,
		},
		"enabled without a provider": {
			set: map[string]attr.Value{
				"action": types.StringValue("enable"), "detection_action": types.StringValue("prevent"),
				"scan_downloads": types.BoolValue(true),
			},
			wantErrors: 1,
		},
		"scanning nothing": {
			set: enabled(map[string]attr.Value{
				"scan_downloads": types.BoolValue(false), "scan_uploads": types.BoolValue(false),
			}),
			wantErrors: 1,
		},
		// opswat, yazamtech and votiro are configured outside this product.
		"external provider without a configuration": {
			set:        enabled(map[string]attr.Value{"provider": types.StringValue("votiro")}),
			wantErrors: 1,
		},
		"external provider with a configuration": {
			set: enabled(map[string]attr.Value{
				"provider": types.StringValue("votiro"), "scan_configuration_id": types.StringValue("cfg-1"),
			}),
		},
		"built-in provider with a configuration": {
			set:        enabled(map[string]attr.Value{"scan_configuration_id": types.StringValue("cfg-1")}),
			wantErrors: 1,
		},
		"detectOnly that blocks": {
			set: enabled(map[string]attr.Value{
				"detection_action": types.StringValue("detectOnly"), "block_on_scan_error": types.BoolValue(true),
			}),
			wantErrors: 1,
		},
		"detectOnly with block settings false": {
			set: enabled(map[string]attr.Value{
				"detection_action":             types.StringValue("detectOnly"),
				"block_on_scan_error":          types.BoolValue(false),
				"block_oversized_files":        types.BoolValue(false),
				"block_unsupported_file_types": types.BoolValue(false),
			}),
			wantErrors: 3,
		},
		"disabled with booleans false": {
			set: map[string]attr.Value{
				"action":                       types.StringValue("disable"),
				"scan_downloads":               types.BoolValue(false),
				"scan_uploads":                 types.BoolValue(false),
				"block_on_scan_error":          types.BoolValue(false),
				"block_oversized_files":        types.BoolValue(false),
				"block_unsupported_file_types": types.BoolValue(false),
			},
			wantErrors: 5,
		},
		"disabled with a boolean set to true": {
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "scan_downloads": types.BoolValue(true),
			},
			wantErrors: 1,
		},
		"detectOnly that only reports": {
			set: enabled(map[string]attr.Value{"detection_action": types.StringValue("detectOnly")}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateMaliciousFileProtection(context.Background(), dataControlsWith(t, "malicious_file_protection", tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateScreenshot(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"plain allow": {set: map[string]attr.Value{"action": types.StringValue("allow")}},
		"allowSpecific with the snipping tool": {set: map[string]attr.Value{
			"action": types.StringValue("allowSpecific"), "allow_browser_snipping_tool": types.BoolValue(true),
		}},
		"allowSpecific with no exception": {
			set: map[string]attr.Value{
				"action":                           types.StringValue("allowSpecific"),
				"allow_browser_snipping_tool":      types.BoolValue(false),
				"allow_specific_screen_share_apps": types.BoolValue(false),
			},
			wantErrors: 1,
		},
		"share apps without ids": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowSpecific"), "allow_specific_screen_share_apps": types.BoolValue(true),
			},
			wantErrors: 1,
		},
		"share apps with ids": {
			set: map[string]attr.Value{
				"action": types.StringValue("allowSpecific"), "allow_specific_screen_share_apps": types.BoolValue(true),
				"allowed_application_ids": strings1("0AP01HWD76QM5HVACMRCNBHFNCP78"),
			},
		},
		"exception under block": {
			set: map[string]attr.Value{
				"action": types.StringValue("block"), "allow_browser_snipping_tool": types.BoolValue(true),
			},
			wantErrors: 1,
		},
		"exceptions false under block": {
			set: map[string]attr.Value{
				"action":                           types.StringValue("block"),
				"allow_browser_snipping_tool":      types.BoolValue(false),
				"allow_specific_screen_share_apps": types.BoolValue(false),
			},
			wantErrors: 2,
		},
		"share apps exception under allow": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"), "allow_specific_screen_share_apps": types.BoolValue(true),
			},
			wantErrors: 1,
		},
		"ids under block": {
			set: map[string]attr.Value{
				"action": types.StringValue("block"), "allowed_application_ids": strings1("0AP01HWD76QM5HVACMRCNBHFNCP78"),
			},
			wantErrors: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateScreenshot(context.Background(), dataControlsWith(t, "screenshot", tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateWatermarking(t *testing.T) {
	t.Parallel()
	wmTypes := dataControlTypesFor(t, "webpage_watermarking")
	settingsType, ok := wmTypes["settings"].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("settings is not an object")
	}

	settings := func(logo, text, qr bool) attr.Value {
		return objectWith(t, settingsType.AttrTypes, map[string]attr.Value{
			"show_company_logo": types.BoolValue(logo),
			"show_text_details": types.BoolValue(text),
			"show_qr_code":      types.BoolValue(qr),
		})
	}

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"enabled with a logo": {set: map[string]attr.Value{
			"action": types.StringValue("enable"), "settings": settings(true, false, false),
		}},
		"enabled showing nothing": {
			set: map[string]attr.Value{
				"action": types.StringValue("enable"), "settings": settings(false, false, false),
			},
			wantErrors: 1,
		},
		"disabled with settings": {
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "settings": settings(true, false, false),
			},
			wantErrors: 1,
		},
		"disabled on its own": {set: map[string]attr.Value{"action": types.StringValue("disable")}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateWatermarking(context.Background(), dataControlsWith(t, "webpage_watermarking", tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateDataMasking(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"showFirst with a count": {set: map[string]attr.Value{
			"action": types.StringValue("enable"), "mask_type": types.StringValue("showFirst"),
			"visible_character_count": types.StringValue("4"),
		}},
		"maskAll with a count": {
			set: map[string]attr.Value{
				"action": types.StringValue("enable"), "mask_type": types.StringValue("maskAll"),
				"visible_character_count": types.StringValue("4"),
			},
			wantErrors: 1,
		},
		"count without a mask type": {
			set: map[string]attr.Value{
				"action": types.StringValue("enable"), "visible_character_count": types.StringValue("4"),
			},
			wantErrors: 1,
		},
		"disabled with a mask type": {
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "mask_type": types.StringValue("maskAll"),
			},
			wantErrors: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateDataMasking(context.Background(), dataControlsWith(t, "webpage_data_masking", tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateSimpleControls(t *testing.T) {
	t.Parallel()
	tgTypes := dataControlTypesFor(t, "typing_guard")
	rowTypes := dataControlTypesFor(t, "read_only_webpage")
	gaTypes := dataControlTypesFor(t, "gen_aiprompt")

	cases := map[string]struct {
		control    string
		set        map[string]attr.Value
		wantErrors int
	}{
		"typing_guard disabled with a prompt": {
			control: "typing_guard",
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "user_prompt": knownObject(t, tgTypes["user_prompt"]),
			},
			wantErrors: 2, // the stray prompt, and a prompt under a non-enable action
		},
		"typing_guard enabled with a prompt": {
			control: "typing_guard",
			set: map[string]attr.Value{
				"action": types.StringValue("enable"), "user_prompt": knownObject(t, tgTypes["user_prompt"]),
			},
		},
		"read_only_webpage disabled with login forms": {
			control: "read_only_webpage",
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "allow_login_forms": types.BoolValue(true),
			},
			wantErrors: 1,
		},
		"read_only_webpage disabled with login forms false": {
			control: "read_only_webpage",
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "allow_login_forms": types.BoolValue(false),
			},
			wantErrors: 1,
		},
		"read_only_webpage disabled with a dialog": {
			control: "read_only_webpage",
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "custom_dialog_text": knownObject(t, rowTypes["custom_dialog_text"]),
			},
			wantErrors: 1,
		},
		"gen_aiprompt allow with a dialog": {
			control: "gen_aiprompt",
			set: map[string]attr.Value{
				"action": types.StringValue("allow"), "custom_dialog_text": knownObject(t, gaTypes["custom_dialog_text"]),
			},
			wantErrors: 1,
		},
		"gen_aiprompt block with a dialog": {
			control: "gen_aiprompt",
			set: map[string]attr.Value{
				"action": types.StringValue("block"), "custom_dialog_text": knownObject(t, gaTypes["custom_dialog_text"]),
			},
		},
		"web_user_interaction enabled without selectors": {
			control:    "web_user_interaction",
			set:        map[string]attr.Value{"action": types.StringValue("enable")},
			wantErrors: 1,
		},
		"web_user_interaction with selectors not yet known": {
			control: "web_user_interaction",
			set: map[string]attr.Value{
				"action":    types.StringValue("enable"),
				"selectors": unknownOf(t, dataControlTypesFor(t, "web_user_interaction")["selectors"]),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateSimpleControls(context.Background(), dataControlsWith(t, tc.control, tc.set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestValidateFileDirection(t *testing.T) {
	t.Parallel()
	fpTypes := gen.FileProtectionValue{}.AttributeTypes(context.Background())
	dlType, ok := fpTypes["file_download"].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("file_download is not an object")
	}
	beforeType, ok := dlType.AttrTypes["before_download"].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("before_download is not an object")
	}
	promptType, ok := beforeType.AttrTypes["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("user_prompt is not an object")
	}

	withPrompt := func(mode string) attr.Value {
		return objectWith(t, beforeType.AttrTypes, map[string]attr.Value{
			"user_prompt": objectWith(t, promptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue(mode),
			}),
		})
	}
	download := func(set map[string]attr.Value) basetypes.ObjectValue {
		return objectWith(t, fpTypes, map[string]attr.Value{
			"file_download": objectWith(t, dlType.AttrTypes, set),
		})
	}

	cases := map[string]struct {
		fileProtection basetypes.ObjectValue
		wantErrors     int
	}{
		"plain allow": {fileProtection: download(map[string]attr.Value{"action": types.StringValue("allow")})},
		"save without a provider": {
			fileProtection: download(map[string]attr.Value{
				"action": types.StringValue("saveToOrganizationStorage"),
			}),
			wantErrors: 1,
		},
		"save with a provider": {
			fileProtection: download(map[string]attr.Value{
				"action":                 types.StringValue("saveToOrganizationStorage"),
				"cloud_storage_provider": types.StringValue("googleDrive"),
			}),
		},
		"provider without saving": {
			fileProtection: download(map[string]attr.Value{
				"action": types.StringValue("allow"), "cloud_storage_provider": types.StringValue("googleDrive"),
			}),
			wantErrors: 1,
		},
		"prompt on a block": {
			fileProtection: download(map[string]attr.Value{
				"action": types.StringValue("block"), "before_download": withPrompt("adminApproval"),
			}),
			wantErrors: 1,
		},
		"prompt on an allow": {
			fileProtection: download(map[string]attr.Value{
				"action": types.StringValue("allow"), "before_download": withPrompt("adminApproval"),
			}),
		},
		"dialog without a block or prompt": {
			fileProtection: download(map[string]attr.Value{
				"action":             types.StringValue("allow"),
				"custom_dialog_text": knownObject(t, dlType.AttrTypes["custom_dialog_text"]),
			}),
			wantErrors: 1,
		},
		"dialog with a block": {
			fileProtection: download(map[string]attr.Value{
				"action":             types.StringValue("block"),
				"custom_dialog_text": knownObject(t, dlType.AttrTypes["custom_dialog_text"]),
			}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFileDownload(context.Background(), tc.fileProtection, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// An object that does not match the generated schema must fail loudly, not
// read as null and skip every check on it.
func TestValidateTrackingReportsASchemaMismatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	attrTypes := gen.TrackingValue{}.AttributeTypes(ctx)
	delete(attrTypes, "data_snippet")
	tracking := objectWith(t, attrTypes, map[string]attr.Value{
		"log_level": types.StringValue("off"),
	})

	var diags diag.Diagnostics
	validateTracking(ctx, tracking,
		types.ObjectNull(gen.DataControlsValue{}.AttributeTypes(ctx)),
		types.ObjectNull(gen.AccessValue{}.AttributeTypes(ctx)),
		&diags)

	if !diags.HasError() {
		t.Fatal("a tracking object missing data_snippet produced no error")
	}
}

// --- each copy of a duplicated check --------------------------------------
//
// The validations are written out once per copy (file_download and file_upload,
// data_out and data_in, each login control, each application segment), so each
// copy gets its own cases: a fix to one copy must not hide a gap in another.

func TestValidateFileUploadChecks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fileProtectionTypes := gen.FileProtectionValue{}.AttributeTypes(ctx)
	fileUploadType, ok := fileProtectionTypes["file_upload"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("file_protection.file_upload is not an object")
	}
	beforeUploadType, ok := fileUploadType.AttrTypes["before_upload"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("file_upload.before_upload is not an object")
	}
	userPromptType, ok := beforeUploadType.AttrTypes["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("file_upload.before_upload.user_prompt is not an object")
	}
	dialog := knownObject(t, fileUploadType.AttrTypes["custom_dialog_text"])

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"block with an active prompt is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("block"),
				"before_upload": objectWith(t, beforeUploadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("warnAndAllow"),
					}),
				}),
			},
			wantErrors: 1, summary: "Prompt on a blocked transfer",
		},
		"allow with an active prompt is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_upload": objectWith(t, beforeUploadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("warnAndAllow"),
					}),
				}),
			},
		},
		"block with a prompt of mode none is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("block"),
				"before_upload": objectWith(t, beforeUploadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("none"),
					}),
				}),
			},
		},
		"duration under mode none is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_upload": objectWith(t, beforeUploadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
					}),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"duration under warnAndAllow is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_upload": objectWith(t, beforeUploadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
					}),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"duration under adminApproval is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_upload": objectWith(t, beforeUploadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
					}),
				}),
			},
		},
		"dialog under allow without a prompt is rejected": {
			set:        map[string]attr.Value{"action": types.StringValue("allow"), "custom_dialog_text": dialog},
			wantErrors: 1, summary: "Unused dialog text",
		},
		"dialog under block is accepted": {
			set: map[string]attr.Value{"action": types.StringValue("block"), "custom_dialog_text": dialog},
		},
		"dialog under allow with an active prompt is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"), "custom_dialog_text": dialog,
				"before_upload": objectWith(t, beforeUploadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("warnAndAllow"),
					}),
				}),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFileUpload(ctx, objectWith(t, fileProtectionTypes, map[string]attr.Value{
				"file_upload": objectWith(t, fileUploadType.AttrTypes, tc.set),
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

func TestValidateFileDownloadPromptDuration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fileProtectionTypes := gen.FileProtectionValue{}.AttributeTypes(ctx)
	fileDownloadType, ok := fileProtectionTypes["file_download"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("file_protection.file_download is not an object")
	}
	beforeDownloadType, ok := fileDownloadType.AttrTypes["before_download"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("file_download.before_download is not an object")
	}
	userPromptType, ok := beforeDownloadType.AttrTypes["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("file_download.before_download.user_prompt is not an object")
	}

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"duration under mode none is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_download": objectWith(t, beforeDownloadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
					}),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"duration under warnAndAllow is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_download": objectWith(t, beforeDownloadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
					}),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"duration under adminApproval is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"before_download": objectWith(t, beforeDownloadType.AttrTypes, map[string]attr.Value{
					"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
						"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
					}),
				}),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFileDownload(ctx, objectWith(t, fileProtectionTypes, map[string]attr.Value{
				"file_download": objectWith(t, fileDownloadType.AttrTypes, tc.set),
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

func TestValidateFileUploadTypeFilterChecks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fileProtectionTypes := gen.FileProtectionValue{}.AttributeTypes(ctx)
	fileUploadType, ok := fileProtectionTypes["file_upload"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("file_protection.file_upload is not an object")
	}
	filterType, ok := fileUploadType.AttrTypes["file_type_filter"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("file_upload.file_type_filter is not an object")
	}

	cases := map[string]struct {
		filter     attr.Value
		wantErrors int
		summary    string
	}{
		"filter omitted is accepted": {filter: nullOf(t, fileUploadType.AttrTypes["file_type_filter"])},
		"neither list named is rejected": {
			filter: objectWith(t, filterType.AttrTypes, nil), wantErrors: 1, summary: "Empty file type filter",
		},
		"predefined_types named is accepted": {
			filter: objectWith(t, filterType.AttrTypes, map[string]attr.Value{"predefined_types": strings1("documents")}),
		},
		"custom_extensions named is accepted": {
			filter: objectWith(t, filterType.AttrTypes, map[string]attr.Value{"custom_extensions": strings1("pdf")}),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateFileUploadTypeFilter(ctx, objectWith(t, fileProtectionTypes, map[string]attr.Value{
				"file_upload": objectWith(t, fileUploadType.AttrTypes, map[string]attr.Value{"file_type_filter": tc.filter}),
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
		"private specific without a selection is rejected": {
			segment: "private", set: map[string]attr.Value{"access_mode": types.StringValue("specific")},
			wantErrors: 1, summary: "Missing application selection",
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
		"non_web specific without a selection is rejected": {
			segment: "non_web", set: map[string]attr.Value{"access_mode": types.StringValue("specific")},
			wantErrors: 1, summary: "Missing application selection",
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
		"local_desktop specific without a selection is rejected": {
			segment: "local_desktop", set: map[string]attr.Value{"access_mode": types.StringValue("specific")},
			wantErrors: 1, summary: "Missing application selection",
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
		"application_groups specific without a selection is rejected": {
			segment: "application_groups", set: map[string]attr.Value{"access_mode": types.StringValue("specific")},
			wantErrors: 1, summary: "Missing application selection",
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

func TestValidateAccessRedirectDialogAndPromptDuration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	accessTypes := gen.AccessValue{}.AttributeTypes(ctx)
	userPromptType, ok := accessTypes["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("access.user_prompt is not an object")
	}

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"redirect dialog text under allow is rejected": {
			set: map[string]attr.Value{
				"action":                       types.StringValue("allow"),
				"enforce_redirect_dialog_text": knownObject(t, accessTypes["enforce_redirect_dialog_text"]),
			},
			wantErrors: 1, summary: "Unused access setting",
		},
		"redirect dialog text under redirect is accepted": {
			set: map[string]attr.Value{
				"action":                       types.StringValue("redirect"),
				"enforce_redirect":             knownObject(t, accessTypes["enforce_redirect"]),
				"enforce_redirect_dialog_text": knownObject(t, accessTypes["enforce_redirect_dialog_text"]),
			},
		},
		"prompt duration under mode none is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("prompt"),
				"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"prompt duration under warnAndAllow is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("prompt"),
				"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
				}),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateAccess(ctx, objectWith(t, accessTypes, tc.set), &diags)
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

func TestValidatePreloginApplicationsEachSegment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	saasType, ok := appTypes["saas"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("applications.saas is not an object")
	}
	saasAny := objectWith(t, saasType.AttrTypes, map[string]attr.Value{"access_mode": types.StringValue("any")})

	cases := map[string]struct {
		segment    string
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"private any is rejected": {
			segment: "private", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
			wantErrors: 1, summary: "Non-SaaS application on a pre-login rule",
		},
		"private none is accepted": {
			segment: "private", set: map[string]attr.Value{"access_mode": types.StringValue("none")},
		},
		"non_web any is rejected": {
			segment: "non_web", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
			wantErrors: 1, summary: "Non-SaaS application on a pre-login rule",
		},
		"non_web none with manual connection is rejected": {
			segment: "non_web", set: map[string]attr.Value{
				"access_mode": types.StringValue("none"), "allow_manual_connection": types.BoolValue(true),
			},
			wantErrors: 1, summary: "Non-SaaS application on a pre-login rule",
		},
		"non_web none is accepted": {
			segment: "non_web", set: map[string]attr.Value{
				"access_mode": types.StringValue("none"), "allow_manual_connection": types.BoolValue(false),
			},
		},
		"local_desktop any is rejected": {
			segment: "local_desktop", set: map[string]attr.Value{"access_mode": types.StringValue("any")},
			wantErrors: 1, summary: "Non-SaaS application on a pre-login rule",
		},
		"local_desktop none is accepted": {
			segment: "local_desktop", set: map[string]attr.Value{"access_mode": types.StringValue("none")},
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
			validatePreloginApplications(ctx, objectWith(t, appTypes, map[string]attr.Value{
				"saas":     saasAny,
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

func TestValidatePreloginWebClassifications(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	saasType, ok := appTypes["saas"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("applications.saas is not an object")
	}
	specificType, ok := saasType.AttrTypes["specific"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("applications.saas.specific is not an object")
	}

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"web classifications are rejected": {
			set:        map[string]attr.Value{"web_classifications": strings1("news")},
			wantErrors: 1, summary: "Web classifications on a pre-login rule",
		},
		"application ids alone are accepted": {
			set: map[string]attr.Value{
				"application_ids": types.SetValueMust(types.StringType, []attr.Value{types.StringValue("0AP01M6E61QG5221RZ0ZKYCQTCAAB")}),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePreloginApplications(ctx, objectWith(t, appTypes, map[string]attr.Value{
				"saas": objectWith(t, saasType.AttrTypes, map[string]attr.Value{
					"access_mode": types.StringValue("specific"),
					"specific":    objectWith(t, specificType.AttrTypes, tc.set),
				}),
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

func TestValidatePreloginAccessEachExtra(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	accessTypes := gen.AccessValue{}.AttributeTypes(ctx)

	cases := map[string]struct {
		field      string
		value      attr.Value
		wantErrors int
	}{
		"action alone is accepted":       {},
		"mfa_required false is accepted": {field: "mfa_required", value: types.BoolValue(false)},
		"address_bar_label is rejected":  {field: "address_bar_label", value: types.StringValue("custom"), wantErrors: 1},
		"authentication_duration_minutes is rejected": {
			field: "authentication_duration_minutes", value: types.StringValue("60"), wantErrors: 1,
		},
		"custom_dialog_text is rejected": {
			field: "custom_dialog_text", value: knownObject(t, accessTypes["custom_dialog_text"]), wantErrors: 1,
		},
		"custom_label is rejected": {
			field: "custom_label", value: knownObject(t, accessTypes["custom_label"]), wantErrors: 1,
		},
		"enforce_redirect is rejected": {
			field: "enforce_redirect", value: knownObject(t, accessTypes["enforce_redirect"]), wantErrors: 1,
		},
		"enforce_redirect_dialog_text is rejected": {
			field: "enforce_redirect_dialog_text", value: knownObject(t, accessTypes["enforce_redirect_dialog_text"]), wantErrors: 1,
		},
		"mfa_required true is rejected": {field: "mfa_required", value: types.BoolValue(true), wantErrors: 1},
		"open_in_prisma_browser is rejected": {
			field: "open_in_prisma_browser", value: knownObject(t, accessTypes["open_in_prisma_browser"]), wantErrors: 1,
		},
		"user_prompt is rejected": {
			field: "user_prompt", value: knownObject(t, accessTypes["user_prompt"]), wantErrors: 1,
		},
		"webpage_frame is rejected": {
			field: "webpage_frame", value: knownObject(t, accessTypes["webpage_frame"]), wantErrors: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			set := map[string]attr.Value{"action": types.StringValue("allow")}
			if tc.field != "" {
				set[tc.field] = tc.value
			}
			var diags diag.Diagnostics
			validatePreloginAccess(ctx, objectWith(t, accessTypes, set), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
			if tc.wantErrors > 0 {
				if diags.Errors()[0].Summary() != "Access control on a pre-login rule" {
					t.Fatalf("summary = %q, want %q", diags.Errors()[0].Summary(), "Access control on a pre-login rule")
				}
				if !strings.Contains(diags.Errors()[0].Detail(), "access."+tc.field) {
					t.Errorf("detail %q does not name access.%s", diags.Errors()[0].Detail(), tc.field)
				}
			}
		})
	}
}

func TestValidatePreloginTrackingEachSetting(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	trackingTypes := gen.TrackingValue{}.AttributeTypes(ctx)

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"off with session recording false is accepted": {
			set: map[string]attr.Value{"log_level": types.StringValue("off"), "session_recording": types.BoolValue(false)},
		},
		"log level on is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("on")},
			wantErrors: 1, summary: "Logging on a pre-login rule",
		},
		"session recording true is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "session_recording": types.BoolValue(true)},
			wantErrors: 1, summary: "Session recording on a pre-login rule",
		},
		"data_snippet false is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "data_snippet": types.BoolValue(false)},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
		"evidence_storage false is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "evidence_storage": types.BoolValue(false)},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
		"evidence_type is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "evidence_type": types.StringValue("screenshot")},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
		"should_log_gen_ai_prompt false is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "should_log_gen_ai_prompt": types.BoolValue(false)},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
		"should_log_query_params false is rejected": {
			set:        map[string]attr.Value{"log_level": types.StringValue("off"), "should_log_query_params": types.BoolValue(false)},
			wantErrors: 1, summary: "Tracking setting on a pre-login rule",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePreloginTracking(ctx, objectWith(t, trackingTypes, tc.set), &diags)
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

func TestValidateLoginControlsUserPromptDuration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	formPromptType, ok := loginControlTypesFor(t, "form_login")["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("form_login.user_prompt is not an object")
	}
	idpPromptType, ok := loginControlTypesFor(t, "idp_login")["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("idp_login.user_prompt is not an object")
	}
	socialPromptType, ok := loginControlTypesFor(t, "social_login")["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("social_login.user_prompt is not an object")
	}
	passkeyPromptType, ok := loginControlTypesFor(t, "passkey_login")["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("passkey_login.user_prompt is not an object")
	}

	cases := map[string]struct {
		control    string
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"form_login duration under mode none is rejected": {
			control: "form_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, formPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
			})},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"form_login duration 0 is rejected": {
			control: "form_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, formPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("0"),
			})},
			wantErrors: 1, summary: "Unsupported prompt duration",
		},
		"form_login duration 60 under warnAndAllow is accepted": {
			control: "form_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, formPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
			})},
		},
		"idp_login duration under mode none is rejected": {
			control: "idp_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, idpPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
			})},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"idp_login duration 0 is rejected": {
			control: "idp_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, idpPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("0"),
			})},
			wantErrors: 1, summary: "Unsupported prompt duration",
		},
		"idp_login duration 60 under warnAndAllow is accepted": {
			control: "idp_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, idpPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
			})},
		},
		"social_login duration under mode none is rejected": {
			control: "social_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, socialPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
			})},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"social_login duration 0 is rejected": {
			control: "social_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, socialPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("0"),
			})},
			wantErrors: 1, summary: "Unsupported prompt duration",
		},
		"social_login duration 60 under warnAndAllow is accepted": {
			control: "social_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, socialPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
			})},
		},
		"passkey_login duration under mode none is rejected": {
			control: "passkey_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, passkeyPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
			})},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"passkey_login duration 0 is rejected": {
			control: "passkey_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, passkeyPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("0"),
			})},
			wantErrors: 1, summary: "Unsupported prompt duration",
		},
		"passkey_login duration 60 under warnAndAllow is accepted": {
			control: "passkey_login",
			set: map[string]attr.Value{"user_prompt": objectWith(t, passkeyPromptType.AttrTypes, map[string]attr.Value{
				"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
			})},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			switch tc.control {
			case "form_login":
				validateFormLogin(ctx, loginControlsWith(t, "form_login", tc.set), &diags)
			case "idp_login":
				validateIdpLogin(ctx, loginControlsWith(t, "idp_login", tc.set), &diags)
			case "social_login":
				validateSocialLogin(ctx, loginControlsWith(t, "social_login", tc.set), &diags)
			case "passkey_login":
				validatePasskeyLogin(ctx, loginControlsWith(t, "passkey_login", tc.set), &diags)
			}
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

func TestValidateIdpAndSocialLoginAllowAllExtras(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	idpTypes := loginControlTypesFor(t, "idp_login")
	socialTypes := loginControlTypesFor(t, "social_login")

	cases := map[string]struct {
		control    string
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"idp_login allowAll with a prompt is rejected": {
			control: "idp_login",
			set: map[string]attr.Value{
				"action": types.StringValue("allowAll"), "user_prompt": knownObject(t, idpTypes["user_prompt"]),
			},
			wantErrors: 1, summary: "Unused idp_login setting",
		},
		"idp_login allowAll with a dialog is rejected": {
			control: "idp_login",
			set: map[string]attr.Value{
				"action": types.StringValue("allowAll"), "custom_dialog_text": knownObject(t, idpTypes["custom_dialog_text"]),
			},
			wantErrors: 1, summary: "Unused idp_login setting",
		},
		"idp_login blockSpecific with a prompt and a dialog is accepted": {
			control: "idp_login",
			set: map[string]attr.Value{
				"action": types.StringValue("blockSpecific"), "providers": strings1("okta.com"),
				"user_prompt":        knownObject(t, idpTypes["user_prompt"]),
				"custom_dialog_text": knownObject(t, idpTypes["custom_dialog_text"]),
			},
		},
		"social_login allowAll with a prompt is rejected": {
			control: "social_login",
			set: map[string]attr.Value{
				"action": types.StringValue("allowAll"), "user_prompt": knownObject(t, socialTypes["user_prompt"]),
			},
			wantErrors: 1, summary: "Unused social_login setting",
		},
		"social_login allowAll with a dialog is rejected": {
			control: "social_login",
			set: map[string]attr.Value{
				"action": types.StringValue("allowAll"), "custom_dialog_text": knownObject(t, socialTypes["custom_dialog_text"]),
			},
			wantErrors: 1, summary: "Unused social_login setting",
		},
		"social_login blockSpecific with a prompt and a dialog is accepted": {
			control: "social_login",
			set: map[string]attr.Value{
				"action": types.StringValue("blockSpecific"), "providers": strings1("google"),
				"user_prompt":        knownObject(t, socialTypes["user_prompt"]),
				"custom_dialog_text": knownObject(t, socialTypes["custom_dialog_text"]),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			switch tc.control {
			case "idp_login":
				validateIdpLogin(ctx, loginControlsWith(t, "idp_login", tc.set), &diags)
			case "social_login":
				validateSocialLogin(ctx, loginControlsWith(t, "social_login", tc.set), &diags)
			}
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

func TestValidateClipboardEachDirection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clipboardTypes := dataControlTypesFor(t, "clipboard")
	dataOutType, ok := clipboardTypes["data_out"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("clipboard.data_out is not an object")
	}
	dataOutPromptType, ok := dataOutType.AttrTypes["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("clipboard.data_out.user_prompt is not an object")
	}
	dataInType, ok := clipboardTypes["data_in"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("clipboard.data_in is not an object")
	}
	dataInPromptType, ok := dataInType.AttrTypes["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("clipboard.data_in.user_prompt is not an object")
	}

	cases := map[string]struct {
		direction  string
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"data_out inactive with a prompt is rejected": {
			direction:  "data_out",
			set:        map[string]attr.Value{"active": types.BoolValue(false), "user_prompt": knownObject(t, dataOutType.AttrTypes["user_prompt"])},
			wantErrors: 1, summary: "Unused clipboard setting",
		},
		"data_out inactive with a dialog is rejected": {
			direction:  "data_out",
			set:        map[string]attr.Value{"active": types.BoolValue(false), "custom_dialog_text": knownObject(t, dataOutType.AttrTypes["custom_dialog_text"])},
			wantErrors: 1, summary: "Unused clipboard setting",
		},
		"data_out inactive with an action is rejected": {
			direction:  "data_out",
			set:        map[string]attr.Value{"active": types.BoolValue(false), "action": types.StringValue("block")},
			wantErrors: 1, summary: "Unused clipboard setting",
		},
		"data_out inactive with exclude_omnibox is rejected": {
			direction:  "data_out",
			set:        map[string]attr.Value{"active": types.BoolValue(false), "exclude_omnibox": types.BoolValue(false)},
			wantErrors: 1, summary: "Unused clipboard setting",
		},
		"data_out inactive alone is accepted": {
			direction: "data_out",
			set:       map[string]attr.Value{"active": types.BoolValue(false)},
		},
		"data_out active without an action is rejected": {
			direction:  "data_out",
			set:        map[string]attr.Value{"active": types.BoolValue(true)},
			wantErrors: 1, summary: "Missing clipboard action",
		},
		"data_out exclude_omnibox under allow is rejected": {
			direction: "data_out",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("allow"), "exclude_omnibox": types.BoolValue(true),
			},
			wantErrors: 1, summary: "Unused clipboard exclusion",
		},
		"data_out exclude_omnibox under block is accepted": {
			direction: "data_out",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("block"), "exclude_omnibox": types.BoolValue(true),
			},
		},
		"data_out prompt duration under mode none is rejected": {
			direction: "data_out",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("block"),
				"user_prompt": objectWith(t, dataOutPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"data_out prompt duration under warnAndAllow is rejected": {
			direction: "data_out",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("block"),
				"user_prompt": objectWith(t, dataOutPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"data_out prompt duration under adminApproval is accepted": {
			direction: "data_out",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("block"),
				"user_prompt": objectWith(t, dataOutPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
		},
		"data_out prompt on the other action is rejected": {
			direction: "data_out",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("allow"),
				"user_prompt": objectWith(t, dataOutPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused clipboard prompt",
		},
		"data_in inactive with a prompt is rejected": {
			direction:  "data_in",
			set:        map[string]attr.Value{"active": types.BoolValue(false), "user_prompt": knownObject(t, dataInType.AttrTypes["user_prompt"])},
			wantErrors: 1, summary: "Unused clipboard setting",
		},
		"data_in inactive with a dialog is rejected": {
			direction:  "data_in",
			set:        map[string]attr.Value{"active": types.BoolValue(false), "custom_dialog_text": knownObject(t, dataInType.AttrTypes["custom_dialog_text"])},
			wantErrors: 1, summary: "Unused clipboard setting",
		},
		"data_in inactive with an action is rejected": {
			direction:  "data_in",
			set:        map[string]attr.Value{"active": types.BoolValue(false), "action": types.StringValue("block")},
			wantErrors: 1, summary: "Unused clipboard setting",
		},
		"data_in inactive with exclude_omnibox is rejected": {
			direction:  "data_in",
			set:        map[string]attr.Value{"active": types.BoolValue(false), "exclude_omnibox": types.BoolValue(false)},
			wantErrors: 1, summary: "Unused clipboard setting",
		},
		"data_in inactive alone is accepted": {
			direction: "data_in",
			set:       map[string]attr.Value{"active": types.BoolValue(false)},
		},
		"data_in active without an action is rejected": {
			direction:  "data_in",
			set:        map[string]attr.Value{"active": types.BoolValue(true)},
			wantErrors: 1, summary: "Missing clipboard action",
		},
		"data_in exclude_omnibox under allow is rejected": {
			direction: "data_in",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("allow"), "exclude_omnibox": types.BoolValue(true),
			},
			wantErrors: 1, summary: "Unused clipboard exclusion",
		},
		"data_in exclude_omnibox under block is accepted": {
			direction: "data_in",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("block"), "exclude_omnibox": types.BoolValue(true),
			},
		},
		"data_in prompt duration under mode none is rejected": {
			direction: "data_in",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("allow"),
				"user_prompt": objectWith(t, dataInPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("none"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"data_in prompt duration under warnAndAllow is rejected": {
			direction: "data_in",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("allow"),
				"user_prompt": objectWith(t, dataInPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"data_in prompt duration under adminApproval is accepted": {
			direction: "data_in",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("allow"),
				"user_prompt": objectWith(t, dataInPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
		},
		"data_in prompt on the other action is rejected": {
			direction: "data_in",
			set: map[string]attr.Value{
				"active": types.BoolValue(true), "action": types.StringValue("block"),
				"user_prompt": objectWith(t, dataInPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused clipboard prompt",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			switch tc.direction {
			case "data_out":
				validateClipboardDataOut(ctx, objectWith(t, dataOutType.AttrTypes, tc.set), &diags)
			case "data_in":
				validateClipboardDataIn(ctx, objectWith(t, dataInType.AttrTypes, tc.set), &diags)
			}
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

func TestValidateMaliciousFileProtectionDisabledSettings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	controlTypes := dataControlTypesFor(t, "malicious_file_protection")

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"disable alone is accepted": {
			set: map[string]attr.Value{"action": types.StringValue("disable")},
		},
		"disable with detection_action is rejected": {
			set:        map[string]attr.Value{"action": types.StringValue("disable"), "detection_action": types.StringValue("detectOnly")},
			wantErrors: 1, summary: "Unused control setting",
		},
		"disable with provider is rejected": {
			set:        map[string]attr.Value{"action": types.StringValue("disable"), "provider": types.StringValue("wildfire")},
			wantErrors: 1, summary: "Unused control setting",
		},
		"disable with scan_configuration_id is rejected": {
			set:        map[string]attr.Value{"action": types.StringValue("disable"), "scan_configuration_id": types.StringValue("some-id")},
			wantErrors: 1, summary: "Unused control setting",
		},
		"disable with custom_dialog_text is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "custom_dialog_text": knownObject(t, controlTypes["custom_dialog_text"]),
			},
			wantErrors: 1, summary: "Unused control setting",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateMaliciousFileProtection(ctx, dataControlsWith(t, "malicious_file_protection", tc.set), &diags)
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

func TestValidateScreenshotPrompt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	userPromptType, ok := dataControlTypesFor(t, "screenshot")["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("screenshot.user_prompt is not an object")
	}

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"prompt under block is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("block"),
				"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt",
		},
		"duration under warnAndAllow is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"duration under adminApproval is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateScreenshot(ctx, dataControlsWith(t, "screenshot", tc.set), &diags)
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

func TestValidateDataMaskingDisabledSettingsAndPrompt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	userPromptType, ok := dataControlTypesFor(t, "webpage_data_masking")["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("webpage_data_masking.user_prompt is not an object")
	}

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"disable alone is accepted": {
			set: map[string]attr.Value{"action": types.StringValue("disable")},
		},
		"disable with mask_type is rejected": {
			set:        map[string]attr.Value{"action": types.StringValue("disable"), "mask_type": types.StringValue("maskAll")},
			wantErrors: 1, summary: "Unused control setting",
		},
		"disable with visible_character_count is rejected": {
			set:        map[string]attr.Value{"action": types.StringValue("disable"), "visible_character_count": types.StringValue("4")},
			wantErrors: 1, summary: "Unused control setting",
		},
		// The prompt is reported both as an unused setting and as an unused prompt.
		"disable with a prompt is rejected twice": {
			set: map[string]attr.Value{
				"action": types.StringValue("disable"),
				"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 2, summary: "Unused prompt",
		},
		"enable with a prompt duration under warnAndAllow is rejected": {
			set: map[string]attr.Value{
				"action": types.StringValue("enable"),
				"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"enable with a prompt duration under adminApproval is accepted": {
			set: map[string]attr.Value{
				"action": types.StringValue("enable"),
				"user_prompt": objectWith(t, userPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateDataMasking(ctx, dataControlsWith(t, "webpage_data_masking", tc.set), &diags)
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

func TestValidateSimpleControlsDialogsPromptsAndSelectors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	typingGuardTypes := dataControlTypesFor(t, "typing_guard")
	typingGuardPromptType, ok := typingGuardTypes["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("typing_guard.user_prompt is not an object")
	}
	livePageScanningTypes := dataControlTypesFor(t, "live_page_scanning")
	printPromptType, ok := dataControlTypesFor(t, "print")["user_prompt"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("print.user_prompt is not an object")
	}
	selectorsType, ok := dataControlTypesFor(t, "web_user_interaction")["selectors"].(basetypes.ListType)
	if !ok {
		t.Fatal("web_user_interaction.selectors is not a list")
	}
	selectorTypes := gen.SelectorsValue{}.AttributeTypes(ctx)
	selectorAttrs := make(map[string]attr.Value, len(selectorTypes))
	for name, typ := range selectorTypes {
		selectorAttrs[name] = nullOf(t, typ)
	}
	selectors := types.ListValueMust(selectorsType.ElemType, []attr.Value{gen.NewSelectorsValueMust(selectorTypes, selectorAttrs)})

	cases := map[string]struct {
		control    string
		set        map[string]attr.Value
		wantErrors int
		summary    string
	}{
		"typing_guard disable with a dialog is rejected": {
			control: "typing_guard",
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "custom_dialog_text": knownObject(t, typingGuardTypes["custom_dialog_text"]),
			},
			wantErrors: 1, summary: "Unused control setting",
		},
		"typing_guard enable with a dialog is accepted": {
			control: "typing_guard",
			set: map[string]attr.Value{
				"action": types.StringValue("enable"), "custom_dialog_text": knownObject(t, typingGuardTypes["custom_dialog_text"]),
			},
		},
		"typing_guard prompt duration under warnAndAllow is rejected": {
			control: "typing_guard",
			set: map[string]attr.Value{
				"action": types.StringValue("enable"),
				"user_prompt": objectWith(t, typingGuardPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"typing_guard prompt duration under adminApproval is accepted": {
			control: "typing_guard",
			set: map[string]attr.Value{
				"action": types.StringValue("enable"),
				"user_prompt": objectWith(t, typingGuardPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
		},
		"live_page_scanning disable with a dialog is rejected": {
			control: "live_page_scanning",
			set: map[string]attr.Value{
				"action": types.StringValue("disable"), "custom_dialog_text": knownObject(t, livePageScanningTypes["custom_dialog_text"]),
			},
			wantErrors: 1, summary: "Unused control setting",
		},
		"live_page_scanning enable with a dialog is accepted": {
			control: "live_page_scanning",
			set: map[string]attr.Value{
				"action": types.StringValue("enable"), "custom_dialog_text": knownObject(t, livePageScanningTypes["custom_dialog_text"]),
			},
		},
		"print block with a prompt is rejected": {
			control: "print",
			set: map[string]attr.Value{
				"action": types.StringValue("block"),
				"user_prompt": objectWith(t, printPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt",
		},
		"print allow with a prompt duration under warnAndAllow is rejected": {
			control: "print",
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"user_prompt": objectWith(t, printPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("warnAndAllow"), "duration_minutes": types.StringValue("60"),
				}),
			},
			wantErrors: 1, summary: "Unused prompt duration",
		},
		"print allow with a prompt duration under adminApproval is accepted": {
			control: "print",
			set: map[string]attr.Value{
				"action": types.StringValue("allow"),
				"user_prompt": objectWith(t, printPromptType.AttrTypes, map[string]attr.Value{
					"mode": types.StringValue("adminApproval"), "duration_minutes": types.StringValue("60"),
				}),
			},
		},
		"web_user_interaction disable with selectors is rejected": {
			control:    "web_user_interaction",
			set:        map[string]attr.Value{"action": types.StringValue("disable"), "selectors": selectors},
			wantErrors: 1, summary: "Unused selectors",
		},
		"web_user_interaction enable with selectors is accepted": {
			control: "web_user_interaction",
			set:     map[string]attr.Value{"action": types.StringValue("enable"), "selectors": selectors},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateSimpleControls(ctx, dataControlsWith(t, tc.control, tc.set), &diags)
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
