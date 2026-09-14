// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_sign_in_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// StateFromAPI folds a response into current — whatever Terraform already holds
// for this rule, which is the plan on create and update and the prior state on
// read.
//
// Starting from it rather than from a zero model is what lets an attribute the
// response does not carry keep its value: positioning is write-only, so the
// assignments below never touch it and the configured value survives.
//
// The mirror of that is the risk: an attribute that current holds and the API
// *does* own must be assigned unconditionally, or genuine drift is invisible.
// Every field the response carries is written below without an "only if empty"
// guard, deliberately.
func StateFromAPI(ctx context.Context, api Response, current gen.SignInRuleModel, diags *diag.Diagnostics) gen.SignInRuleModel {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.Mode = types.StringValue(api.Mode)
	m.Action = types.StringValue(api.Action)
	m.Priority = types.Int64Value(api.Priority)

	// The API returns an unset description as "" rather than omitting it.
	// Mapped straight through, an unconfigured (null) description would plan as
	// a change to "" on every run.
	m.Description = core.StringOrNull(api.Description)

	scopeTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	planned, d := current.Scope.ToObjectValue(ctx)
	diags.Append(d...)
	scope, d := gen.NewScopeValue(scopeTypes,
		shared.ScopeToState(ctx, api.Scope, planned, scopeTypes, diags).Attributes())
	diags.Append(d...)
	m.Scope = scope

	sectionTypes := gen.SectionValue{}.AttributeTypes(ctx)
	plain := shared.SectionToState(api.Section, sectionTypes, diags)
	if plain.IsNull() {
		// A rule at top level, in no section. Null and an object of nulls are
		// different values; returning the wrong one plans a diff forever.
		m.Section = gen.NewSectionValueNull()
	} else {
		section, d := gen.NewSectionValue(sectionTypes, plain.Attributes())
		diags.Append(d...)
		m.Section = section
	}

	// positioning is deliberately not assigned: the API never returns it, so
	// state keeps whatever current carried.

	return m
}

// DataSourceStateFromAPI builds the singular data source's state.
//
// It is separate from the resource's, and not a wrapper around it, because the
// generator emits a distinct package per data source: dsgen.ScopeValue and
// gen.ScopeValue are unrelated Go types. What they *do* share is the conversion
// underneath — shared.ScopeToState takes its attribute types from whichever
// schema is passed in, so the mapping itself is written once.
//
// There is nothing to fold into here. A data source has no plan and no prior
// state, so an attribute the response omits is genuinely absent — which is why
// positioning has no counterpart in the data source schema at all.
func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) dsgen.SignInRuleModel {
	m := dsgen.SignInRuleModel{
		Id:          types.StringValue(api.Id),
		Name:        types.StringValue(api.Name),
		Mode:        types.StringValue(api.Mode),
		Action:      types.StringValue(api.Action),
		Priority:    types.Int64Value(api.Priority),
		Description: core.StringOrNull(api.Description),
	}

	scopeTypes := dsgen.ScopeValue{}.AttributeTypes(ctx)
	scope, d := dsgen.NewScopeValue(scopeTypes,
		// No plan to compare against, so the response's list order stands.
		shared.ScopeToState(ctx, api.Scope, types.ObjectNull(scopeTypes), scopeTypes, diags).Attributes())
	diags.Append(d...)
	m.Scope = scope

	sectionTypes := dsgen.SectionValue{}.AttributeTypes(ctx)
	plain := shared.SectionToState(api.Section, sectionTypes, diags)
	if plain.IsNull() {
		m.Section = dsgen.NewSectionValueNull()
	} else {
		section, d := dsgen.NewSectionValue(sectionTypes, plain.Attributes())
		diags.Append(d...)
		m.Section = section
	}

	return m
}
