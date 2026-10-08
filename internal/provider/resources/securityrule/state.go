// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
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

	scopeTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	planned, d := current.Scope.ToObjectValue(ctx)
	diags.Append(d...)
	scope, d := gen.NewScopeValue(scopeTypes,
		shared.ScopeToState(ctx, api.Scope, planned, scopeTypes, diags).Attributes())
	diags.Append(d...)
	m.Scope = scope

	controlTypes := gen.ControlsValue{}.AttributeTypes(ctx)
	if attrs, ok := controlsState(ctx, api.Controls, controlTypes, diags); ok {
		controls, d := gen.NewControlsValue(controlTypes, attrs)
		diags.Append(d...)
		m.Controls = controls
	} else {
		m.Controls = gen.NewControlsValueNull()
	}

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

	scopeTypes := dsgen.ScopeValue{}.AttributeTypes(ctx)
	scope, d := dsgen.NewScopeValue(scopeTypes,
		// No plan to compare against, so the response's list order stands.
		shared.ScopeToState(ctx, api.Scope, types.ObjectNull(scopeTypes), scopeTypes, diags).Attributes())
	diags.Append(d...)
	m.Scope = scope

	controlTypes := dsgen.ControlsValue{}.AttributeTypes(ctx)
	if attrs, ok := controlsState(ctx, api.Controls, controlTypes, diags); ok {
		controls, d := dsgen.NewControlsValue(controlTypes, attrs)
		diags.Append(d...)
		m.Controls = controls
	} else {
		m.Controls = dsgen.NewControlsValueNull()
	}

	return m
}

// controlsState reflects all 61 controls in one call: the tfsdk tags in
// types.go carry the mapping, so there is nothing per-control to write. The
// caller lifts the attributes into its own package's generated type.
//
// Reflection cannot be pointed at a generated value — reflect.FromValue checks
// attr.Value before it looks at the Go kind and hands it straight back — so the
// plain struct is what goes in.
//
// Returns false when there is nothing to build from. A null object carries no
// attributes at all, so handing its (empty) map to NewControlsValue fails on
// every one of the 61.
func controlsState(ctx context.Context, api *Controls, attrTypes map[string]attr.Type, diags *diag.Diagnostics) (map[string]attr.Value, bool) {
	if api == nil {
		return nil, false
	}

	obj, d := types.ObjectValueFrom(ctx, attrTypes, api)
	diags.Append(d...)
	if d.HasError() {
		return nil, false
	}
	return obj.Attributes(), true
}
