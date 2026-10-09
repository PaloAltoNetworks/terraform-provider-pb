// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_security_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// StateFromAPI folds a response into current — the plan on create and update,
// the prior state on read.
//
// An attribute the API owns is assigned unconditionally, with no "only if
// empty" guard, or genuine drift is invisible.
func StateFromAPI(ctx context.Context, api Response, current gen.SecurityRuleModel, diags *diag.Diagnostics) gen.SecurityRuleModel {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.Mode = types.StringValue(api.Mode)

	// The API returns an unset description as "" rather than omitting it.
	// Mapped straight through, an unconfigured description would plan as a
	// change to "" on every run.
	m.Description = core.StringOrNull(api.Description)

	m.Scope = scopeState(ctx, api.Scope, current.Scope, diags)
	m.Controls = controlsState(ctx, api.Controls, diags)

	// priority and section are not in the schema: ordering belongs to
	// pb_policy_positions.

	return m
}

// DataSourceStateFromAPI builds the singular data source's state.
//
// Separate from the resource's, and not a wrapper around it, because the
// generator emits a distinct package per data source: dsgen.ControlsValue and
// gen.ControlsValue are unrelated Go types. The conversions underneath are
// shared — each takes its attribute types from whichever schema is passed in.
//
// There is nothing to fold into. A data source has no plan and no prior state,
// so an attribute the response omits is genuinely absent.
func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) dsgen.SecurityRuleModel {
	m := dsgen.SecurityRuleModel{
		Id:          types.StringValue(api.Id),
		Name:        types.StringValue(api.Name),
		Mode:        types.StringValue(api.Mode),
		Description: core.StringOrNull(api.Description),
	}

	m.Scope = dataSourceScopeState(ctx, api.Scope, diags)
	m.Controls = dataSourceControlsState(ctx, api.Controls, diags)

	return m
}

func scopeState(ctx context.Context, apiScope shared.ScopeAPI, current gen.ScopeValue, diags *diag.Diagnostics) gen.ScopeValue {
	attrTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	currentObj, d := current.ToObjectValue(ctx)
	diags.Append(d...)
	obj := shared.ScopeToState(ctx, apiScope, currentObj, attrTypes, diags)
	stateValue, d := gen.NewScopeValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

// controlsState reflects all 61 controls in one call: the tfsdk tags in
// types.go carry the mapping, so there is nothing per-control to write.
//
// Reflection cannot be pointed at a generated value — reflect.FromValue checks
// attr.Value before it looks at the Go kind and hands it straight back — so the
// plain struct is what goes in.
func controlsState(ctx context.Context, apiValue *Controls, diags *diag.Diagnostics) gen.ControlsValue {
	attrTypes := gen.ControlsValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return gen.NewControlsValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return gen.NewControlsValueNull()
	}

	stateValue, d := gen.NewControlsValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func dataSourceScopeState(ctx context.Context, apiScope shared.ScopeAPI, diags *diag.Diagnostics) dsgen.ScopeValue {
	attrTypes := dsgen.ScopeValue{}.AttributeTypes(ctx)
	// Null plan: no order to preserve, so the response's stands.
	obj := shared.ScopeToState(ctx, apiScope, types.ObjectNull(attrTypes), attrTypes, diags)
	stateValue, d := dsgen.NewScopeValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}

func dataSourceControlsState(ctx context.Context, apiValue *Controls, diags *diag.Diagnostics) dsgen.ControlsValue {
	attrTypes := dsgen.ControlsValue{}.AttributeTypes(ctx)
	if apiValue == nil {
		return dsgen.NewControlsValueNull()
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return dsgen.NewControlsValueNull()
	}

	stateValue, d := dsgen.NewControlsValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return stateValue
}
