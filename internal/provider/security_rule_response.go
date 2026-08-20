// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// securityRuleAPIResponse is the GET body. scope decodes through shared.ScopeAPI,
// which tolerates the API read-expanding entity references into objects; section
// and policy_profile are nullable {id,name} pairs.
type securityRuleAPIResponse struct {
	Id            string              `json:"id"`
	Name          string              `json:"name"`
	Mode          string              `json:"mode"`
	Description   *string             `json:"description"`
	Scope         shared.ScopeAPI     `json:"scope"`
	Section       *shared.RuleSection `json:"section"`
	PolicyProfile *shared.RuleSection `json:"policyProfile"`
}

// stateFromAPI builds resource state from the API response, starting from base
// (the plan on create/update, prior state on read) so that attributes the
// response does not carry keep their existing value.
func stateFromAPI(ctx context.Context, api securityRuleAPIResponse, base gen.SecurityRuleModel, diags *diag.Diagnostics) gen.SecurityRuleModel {
	m := base
	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.Mode = types.StringValue(api.Mode)
	// The API returns an unset description as "" rather than omitting it. Mapping
	// that straight through would make an unconfigured (null) description plan as
	// a change to "" on every run, so the empty string is normalised back to null.
	if api.Description == nil || *api.Description == "" {
		m.Description = types.StringNull()
	} else {
		m.Description = types.StringValue(*api.Description)
	}
	m.Scope = scopeValueFromAPI(ctx, api.Scope, diags)
	m.Section = sectionValue(ctx, api.Section, diags)
	m.PolicyProfile = policyProfileValue(ctx, api.PolicyProfile, diags)
	return m
}

// scopeValueFromAPI converts the response scope into the generated ScopeValue.
// ToBody normalises the read-expanded form back to plain id lists, and each
// dimension is always present in the response.
func scopeValueFromAPI(ctx context.Context, api shared.ScopeAPI, diags *diag.Diagnostics) gen.ScopeValue {
	b := api.ToBody(ctx)
	attrTypes := gen.ScopeValue{}.AttributeTypes(ctx)

	obj := func(name string, v any) attr.Value {
		t, ok := attrTypes[name].(types.ObjectType)
		if !ok {
			diags.AddError("Error reading Security Rule", "scope."+name+" is not an object type")
			return types.ObjectNull(nil)
		}
		o, d := types.ObjectValueFrom(ctx, t.AttrTypes, v)
		diags.Append(d...)
		return o
	}

	v, d := gen.NewScopeValue(attrTypes, map[string]attr.Value{
		"device_groups": obj("device_groups", b.DeviceGroups),
		"locations":     obj("locations", b.Locations),
		"private_ips":   obj("private_ips", b.PrivateIps),
		"public_ips":    obj("public_ips", b.PublicIps),
		"users":         obj("users", b.Users),
	})
	diags.Append(d...)
	return v
}

func sectionValue(ctx context.Context, s *shared.RuleSection, diags *diag.Diagnostics) gen.SectionValue {
	if s == nil {
		return gen.NewSectionValueNull()
	}
	v, d := gen.NewSectionValue(gen.SectionValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"id":   types.StringPointerValue(s.Id),
		"name": types.StringPointerValue(s.Name),
	})
	diags.Append(d...)
	return v
}

func policyProfileValue(ctx context.Context, s *shared.RuleSection, diags *diag.Diagnostics) gen.PolicyProfileValue {
	if s == nil {
		return gen.NewPolicyProfileValueNull()
	}
	v, d := gen.NewPolicyProfileValue(gen.PolicyProfileValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"id":   types.StringPointerValue(s.Id),
		"name": types.StringPointerValue(s.Name),
	})
	diags.Append(d...)
	return v
}
