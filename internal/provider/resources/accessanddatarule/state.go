// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_access_and_data_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// StateFromAPI folds a response into current — the plan on create and update,
// the prior state on read.
func StateFromAPI(ctx context.Context, api Response, current gen.AccessAndDataRuleModel, diags *diag.Diagnostics) gen.AccessAndDataRuleModel {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Access = accessState(ctx, api.Access, diags)
	m.Name = types.StringValue(api.Name)
	m.Mode = types.StringValue(api.Mode)
	m.Applications = applicationsState(ctx, api.Applications, diags)
	m.Description = core.StringOrNull(api.Description) // convert "" to null
	m.AuthenticationState = authenticateStateTerraformState(api.AuthenticationState)
	m.Tracking = trackingState(ctx, api.Tracking, diags)
	m.Scope = scopeState(ctx, api.Scope, current.Scope, diags)
	m.LoginControls = loginControlsState(ctx, api.LoginControls, diags)
	m.DataControls = dataControlsState(ctx, api.DataControls, diags)

	return m
}

func scopeState(ctx context.Context, apiScope shared.ScopeAPI, current gen.ScopeValue, diags *diag.Diagnostics) gen.ScopeValue {
	scopeAttrTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	currentScopeObj, d := current.ToObjectValue(ctx)
	diags.Append(d...)
	scopeObj := shared.ScopeToState(ctx, apiScope, currentScopeObj, scopeAttrTypes, diags)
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

func authenticateStateTerraformState(apiValue *string) basetypes.StringValue {
	authenticationState := types.StringPointerValue(apiValue)
	if authenticationState.IsNull() { // null means "authenticated"
		return types.StringValue("authenticated")
	} else {
		return authenticationState
	}
}

// accessState maps the access subtree. The tfsdk tags in types.go carry the
// mapping; NewAccessValue puts the plain object back into the model's
// generated type.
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

// DataSourceStateFromAPI builds the data source's state. Separate because the
// generated model is a different type and there is nothing to fold into.
//
// TODO: mirror the resource's StateFromAPI in this package's types.
func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) dsgen.AccessAndDataRuleModel {
	return dsgen.AccessAndDataRuleModel{
		Id: types.StringValue(api.Id),
	}
}
