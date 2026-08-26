// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// signInRuleAPIResponse is the GET body. There is no controls tree and no
// policy_profile; section is a nullable {id,name} pair.
type signInRuleAPIResponse struct {
	Id          string              `json:"id"`
	Name        string              `json:"name"`
	Mode        string              `json:"mode"`
	Action      string              `json:"action"`
	Description *string             `json:"description"`
	Scope       shared.ScopeAPI     `json:"scope"`
	Priority    int64               `json:"priority"`
	Section     *shared.RuleSection `json:"section"`
}

// signInRuleStateFromAPI builds state from the response, starting from base (the
// plan on create/update, prior state on read) so attributes the response does not
// carry keep their existing value.
func signInRuleStateFromAPI(ctx context.Context, api signInRuleAPIResponse, base gen.SignInRuleModel, diags *diag.Diagnostics) gen.SignInRuleModel {
	m := base

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.Mode = types.StringValue(api.Mode)
	m.Action = types.StringValue(api.Action)
	m.Priority = types.Int64Value(api.Priority)

	// The API returns an unset description as "" rather than omitting it. Mapped
	// straight through, an unconfigured (null) description would plan as a change
	// to "" on every run.
	if api.Description == nil || *api.Description == "" {
		m.Description = types.StringNull()
	} else {
		m.Description = types.StringValue(*api.Description)
	}

	scope := scopeFromAPI(api.Scope, gen.ScopeValue{}.AttributeTypes(ctx), diags)
	scopeValue, d := gen.NewScopeValue(gen.ScopeValue{}.AttributeTypes(ctx), scope.Attributes())
	diags.Append(d...)
	m.Scope = scopeValue
	section := sectionFromAPI(api.Section, gen.SectionValue{}.AttributeTypes(ctx), diags)
	if section.IsNull() {
		m.Section = gen.NewSectionValueNull()
	} else {
		sectionValue, d := gen.NewSectionValue(gen.SectionValue{}.AttributeTypes(ctx), section.Attributes())
		diags.Append(d...)
		m.Section = sectionValue
	}

	// positioning is write-only: the API never returns it, so state keeps whatever
	// was configured (already carried in base).

	return m
}
