// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/datasource_access_and_data_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

// current is the plan on create and update, the prior state on read.
func StateFromAPI(ctx context.Context, api Response, current gen.AccessAndDataRuleModel, diags *diag.Diagnostics) gen.AccessAndDataRuleModel {
	m := current

	keepTrackingFlagsFromConfiguration(&api, current)
	preLogin := api.AuthenticationState != nil && *api.AuthenticationState == "unauthenticated"

	m.Id = types.StringValue(api.Id)
	m.Access = keepOmittedValuesForOpenInPrismaBrowser(ctx, accessState(ctx, api.Access, diags), current.Access, preLogin, diags)
	m.Name = types.StringValue(api.Name)
	m.Mode = types.StringValue(api.Mode)
	m.Applications = applicationsState(ctx, api.Applications, diags)
	m.Description = core.StringOrNull(api.Description) // convert "" to null
	m.AuthenticationState = authenticateStateTerraformState(api.AuthenticationState)
	m.Tracking = trackingState(ctx, api.Tracking, diags)
	m.Scope = scopeState(ctx, api.Scope, diags)
	m.LoginControls = loginControlsState(ctx, api.LoginControls, diags)
	m.DataControls = keepOmittedValuesForBeforeFilesActions(ctx, dataControlsState(ctx, api.DataControls, diags), current.DataControls, preLogin, diags)
	m.Dlp = dlpState(ctx, api.Dlp, diags)

	return m
}

func scopeState(ctx context.Context, apiScope shared.ScopeAPI, diags *diag.Diagnostics) gen.ScopeValue {
	scopeAttrTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	scopeObj := shared.ScopeToState(ctx, apiScope, scopeAttrTypes, diags)
	scopeValue, d := gen.NewScopeValue(scopeAttrTypes, scopeObj.Attributes())
	diags.Append(d...)
	return scopeValue
}

func applicationsState(ctx context.Context, apiValue *ApplicationsAPI, diags *diag.Diagnostics) gen.ApplicationsValue {
	attrTypes := gen.ApplicationsValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return gen.NewApplicationsValueNull()
	}
	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return gen.NewApplicationsValueNull()
	}

	stateValue, d := gen.NewApplicationsValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

// Absence is how the API encodes "authenticated". Works only while the
// attribute stays Computed and this always returns a value.
func authenticateStateTerraformState(apiValue *string) basetypes.StringValue {
	if authenticationState := core.StringOrNull(apiValue); !authenticationState.IsNull() {
		return authenticationState
	}
	return types.StringValue("authenticated")
}

// The tfsdk tags in types.go carry the mapping; NewAccessValue puts the plain
// object back into the model's generated type.
func accessState(ctx context.Context, apiValue *Access, diags *diag.Diagnostics) gen.AccessValue {
	attrTypes := gen.AccessValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return gen.NewAccessValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return gen.NewAccessValueNull()
	}

	stateValue, d := gen.NewAccessValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func trackingState(ctx context.Context, apiValue *Tracking, diags *diag.Diagnostics) gen.TrackingValue {
	attrTypes := gen.TrackingValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return gen.NewTrackingValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return gen.NewTrackingValueNull()
	}
	stateValue, d := gen.NewTrackingValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}
func dataControlsState(ctx context.Context, apiValue *DataControls, diags *diag.Diagnostics) gen.DataControlsValue {
	attrTypes := gen.DataControlsValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return gen.NewDataControlsValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return gen.NewDataControlsValueNull()
	}
	stateValue, d := gen.NewDataControlsValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func dlpState(ctx context.Context, apiValue *Dlp, diags *diag.Diagnostics) gen.DlpValue {
	attrTypes := gen.DlpValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return gen.NewDlpValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return gen.NewDlpValueNull()
	}
	stateValue, d := gen.NewDlpValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func loginControlsState(ctx context.Context, apiValue *LoginControls, diags *diag.Diagnostics) gen.LoginControlsValue {
	attrTypes := gen.LoginControlsValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return gen.NewLoginControlsValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return gen.NewLoginControlsValueNull()
	}
	stateValue, d := gen.NewLoginControlsValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

// Separate from StateFromAPI only because the generator emits a package per
// resource and per data source, so dsgen.AccessValue and gen.AccessValue are
// unrelated Go types. Same schema, same conversions, dsgen's types.
func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) dsgen.AccessAndDataRuleModel {
	m := dsgen.AccessAndDataRuleModel{
		Id:                  types.StringValue(api.Id),
		Name:                types.StringValue(api.Name),
		Mode:                types.StringValue(api.Mode),
		Description:         core.StringOrNull(api.Description),
		AuthenticationState: authenticateStateTerraformState(api.AuthenticationState),
	}

	m.Access = dataSourceAccessState(ctx, api.Access, diags)
	m.Applications = dataSourceApplicationsState(ctx, api.Applications, diags)
	m.DataControls = dataSourceDataControlsState(ctx, api.DataControls, diags)
	m.LoginControls = dataSourceLoginControlsState(ctx, api.LoginControls, diags)
	m.Tracking = dataSourceTrackingState(ctx, api.Tracking, diags)
	m.Scope = dataSourceScopeState(ctx, api.Scope, diags)
	m.Dlp = dataSourceDlpState(ctx, api.Dlp, diags)

	return m
}

func dataSourceAccessState(ctx context.Context, apiValue *Access, diags *diag.Diagnostics) dsgen.AccessValue {
	attrTypes := dsgen.AccessValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return dsgen.NewAccessValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return dsgen.NewAccessValueNull()
	}
	stateValue, d := dsgen.NewAccessValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func dataSourceApplicationsState(ctx context.Context, apiValue *ApplicationsAPI, diags *diag.Diagnostics) dsgen.ApplicationsValue {
	attrTypes := dsgen.ApplicationsValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return dsgen.NewApplicationsValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return dsgen.NewApplicationsValueNull()
	}
	stateValue, d := dsgen.NewApplicationsValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func dataSourceDataControlsState(ctx context.Context, apiValue *DataControls, diags *diag.Diagnostics) dsgen.DataControlsValue {
	attrTypes := dsgen.DataControlsValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return dsgen.NewDataControlsValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return dsgen.NewDataControlsValueNull()
	}
	stateValue, d := dsgen.NewDataControlsValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func dataSourceDlpState(ctx context.Context, apiValue *Dlp, diags *diag.Diagnostics) dsgen.DlpValue {
	attrTypes := dsgen.DlpValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return dsgen.NewDlpValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return dsgen.NewDlpValueNull()
	}
	stateValue, d := dsgen.NewDlpValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func dataSourceLoginControlsState(ctx context.Context, apiValue *LoginControls, diags *diag.Diagnostics) dsgen.LoginControlsValue {
	attrTypes := dsgen.LoginControlsValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return dsgen.NewLoginControlsValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return dsgen.NewLoginControlsValueNull()
	}
	stateValue, d := dsgen.NewLoginControlsValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func dataSourceTrackingState(ctx context.Context, apiValue *Tracking, diags *diag.Diagnostics) dsgen.TrackingValue {
	attrTypes := dsgen.TrackingValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return dsgen.NewTrackingValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return dsgen.NewTrackingValueNull()
	}
	stateValue, d := dsgen.NewTrackingValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func dataSourceScopeState(ctx context.Context, apiScope shared.ScopeAPI, diags *diag.Diagnostics) dsgen.ScopeValue {
	scopeAttrTypes := dsgen.ScopeValue{}.AttributeTypes(ctx)
	// Null plan: no order to preserve, so the response's stands.
	scopeObj := shared.ScopeToState(ctx, apiScope, scopeAttrTypes, diags)
	scopeValue, d := dsgen.NewScopeValue(scopeAttrTypes, scopeObj.Attributes())
	diags.Append(d...)
	return scopeValue
}
