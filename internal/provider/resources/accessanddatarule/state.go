// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_access_and_data_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// StateFromAPI folds a response into current — the plan on create and update,
// the prior state on read.
func StateFromAPI(ctx context.Context, api Response, current gen.AccessAndDataRuleModel, diags *diag.Diagnostics) gen.AccessAndDataRuleModel {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Access = accessState(ctx, api.Access, diags)

	// Still to do: applications, authentication_state, data_controls,
	// description, login_controls, mode, name, scope, tracking.

	return m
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

// DataSourceStateFromAPI builds the data source's state. Separate because the
// generated model is a different type and there is nothing to fold into.
//
// TODO: mirror the resource's StateFromAPI in this package's types.
func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) dsgen.AccessAndDataRuleModel {
	return dsgen.AccessAndDataRuleModel{
		Id: types.StringValue(api.Id),
	}
}
