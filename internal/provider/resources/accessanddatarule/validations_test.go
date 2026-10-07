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
			validateApplicationSegments(tc.applications, &diags)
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
			validateApplicationSegments(tc.applications, &diags)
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
			validateAccess(tc.access, &diags)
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
			validateAccess(accessWith(t, map[string]attr.Value{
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
			validateAccess(tc.access, &diags)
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
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateTracking(tc.tracking, noControls, allow, &diags)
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
			validateTracking(tracking, tc.dataControls, allow, &diags)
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
			validateTracking(tracking, withControl, allow, &diags)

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
			validateTracking(tracking, tc.dataControls, access, &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

// --- pre-login -------------------------------------------------------------

// preloginBase is the minimal rule the constraints accept: saas any, allow, no
// logging. Each case below breaks exactly one thing.
func preloginBase(t *testing.T) preloginRule {
	t.Helper()
	ctx := context.Background()
	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	saasTypes := gen.SaasValue{}.AttributeTypes(ctx)

	return preloginRule{
		mode:  types.StringValue("active"),
		scope: types.ObjectNull(gen.ScopeValue{}.AttributeTypes(ctx)),
		applications: objectWith(t, appTypes, map[string]attr.Value{
			"saas": objectWith(t, saasTypes, map[string]attr.Value{
				"access_mode": types.StringValue("any"),
			}),
		}),
		access:        accessWith(t, map[string]attr.Value{"action": types.StringValue("allow")}),
		loginControls: types.ObjectNull(loginControlTypes()),
		dataControls:  types.ObjectNull(dataControlTypes()),
		tracking:      trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("off")}),
	}
}

func TestValidatePrelogin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	unauthenticated := types.StringValue("unauthenticated")

	appTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	saasTypes := gen.SaasValue{}.AttributeTypes(ctx)
	privateTypes := gen.PrivateValue{}.AttributeTypes(ctx)
	scopeTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	usersTypes := gen.UsersValue{}.AttributeTypes(ctx)

	cases := map[string]struct {
		mutate     func(*preloginRule)
		wantErrors int
	}{
		"the minimal rule": {mutate: func(*preloginRule) {}},
		"with a scope": {
			mutate: func(r *preloginRule) {
				r.scope = objectWith(t, scopeTypes, map[string]attr.Value{
					"users": objectWith(t, usersTypes, map[string]attr.Value{
						"users": types.ListValueMust(types.StringType,
							[]attr.Value{types.StringValue("0UR01KT760SEQG867237CP0YZEJYC")}),
					}),
				})
			},
			wantErrors: 1,
		},
		"an all-any scope is not a scope": {
			mutate: func(r *preloginRule) {
				r.scope = objectWith(t, scopeTypes, map[string]attr.Value{
					"users": objectWith(t, usersTypes, map[string]attr.Value{
						"is_any": types.BoolValue(true),
						"users":  types.ListValueMust(types.StringType, nil),
					}),
				})
			},
		},
		"monitor mode": {
			mutate:     func(r *preloginRule) { r.mode = types.StringValue("monitor") },
			wantErrors: 1,
		},
		"disabled mode is fine": {
			mutate: func(r *preloginRule) { r.mode = types.StringValue("disabled") },
		},
		"a private application": {
			mutate: func(r *preloginRule) {
				r.applications = objectWith(t, appTypes, map[string]attr.Value{
					"saas": objectWith(t, saasTypes, map[string]attr.Value{
						"access_mode": types.StringValue("any"),
					}),
					"private": objectWith(t, privateTypes, map[string]attr.Value{
						"access_mode": types.StringValue("any"),
					}),
				})
			},
			wantErrors: 1,
		},
		"no saas and no groups": {
			mutate: func(r *preloginRule) {
				r.applications = objectWith(t, appTypes, map[string]attr.Value{
					"saas": objectWith(t, saasTypes, map[string]attr.Value{
						"access_mode": types.StringValue("none"),
					}),
				})
			},
			wantErrors: 1,
		},
		"tenant conditions": {
			mutate: func(r *preloginRule) {
				r.applications = objectWith(t, appTypes, map[string]attr.Value{
					"saas": objectWith(t, saasTypes, map[string]attr.Value{
						"access_mode": types.StringValue("any"),
					}),
					"tenant_conditions": knownObject(t, appTypes["tenant_conditions"]),
				})
			},
			wantErrors: 1,
		},
		"a prompt action": {
			mutate: func(r *preloginRule) {
				r.access = accessWith(t, map[string]attr.Value{"action": types.StringValue("prompt")})
			},
			wantErrors: 1,
		},
		"mfa required": {
			mutate: func(r *preloginRule) {
				r.access = accessWith(t, map[string]attr.Value{
					"action": types.StringValue("allow"), "mfa_required": types.BoolValue(true),
				})
			},
			wantErrors: 1,
		},
		"mfa_required false is the schema default, not a violation": {
			mutate: func(r *preloginRule) {
				r.access = accessWith(t, map[string]attr.Value{
					"action": types.StringValue("allow"), "mfa_required": types.BoolValue(false),
				})
			},
		},
		"login controls": {
			mutate: func(r *preloginRule) {
				r.loginControls = objectWith(t, loginControlTypes(), nil)
			},
			wantErrors: 1,
		},
		"data controls": {
			mutate: func(r *preloginRule) {
				r.dataControls = objectWith(t, dataControlTypes(), nil)
			},
			wantErrors: 1,
		},
		"logging on": {
			mutate: func(r *preloginRule) {
				r.tracking = trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("on")})
			},
			wantErrors: 1,
		},
		"session recording": {
			mutate: func(r *preloginRule) {
				r.tracking = trackingWith(t, map[string]attr.Value{
					"log_level": types.StringValue("off"), "session_recording": types.BoolValue(true),
				})
			},
			wantErrors: 1,
		},
		"a false session_recording round-trips from GET": {
			mutate: func(r *preloginRule) {
				r.tracking = trackingWith(t, map[string]attr.Value{
					"log_level": types.StringValue("off"), "session_recording": types.BoolValue(false),
				})
			},
		},
		"another tracking field": {
			mutate: func(r *preloginRule) {
				r.tracking = trackingWith(t, map[string]attr.Value{
					"log_level": types.StringValue("off"), "should_log_query_params": types.BoolValue(false),
				})
			},
			wantErrors: 1,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rule := preloginBase(t)
			tc.mutate(&rule)
			var diags diag.Diagnostics
			validatePrelogin(unauthenticated, rule, &diags)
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

	rule := preloginBase(t)
	rule.mode = types.StringValue("monitor")
	rule.loginControls = objectWith(t, loginControlTypes(), nil)
	rule.tracking = trackingWith(t, map[string]attr.Value{"log_level": types.StringValue("enhanced")})

	for name, state := range map[string]basetypes.StringValue{
		"authenticated": types.StringValue("authenticated"),
		"omitted":       types.StringNull(),
		"not yet known": types.StringUnknown(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validatePrelogin(state, rule, &diags)
			if errorCount(diags) != 0 {
				t.Fatalf("errors = %v, want none", diags.Errors())
			}
		})
	}
}
