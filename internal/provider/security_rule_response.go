// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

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
	Priority      int64               `json:"priority"`
	Section       *shared.RuleSection `json:"section"`
	PolicyProfile *shared.RuleSection `json:"policyProfile"`
	Controls      *controlsBody       `json:"controls"`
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
	m.Priority = types.Int64Value(api.Priority)
	m.Scope = scopeValueFromAPI(ctx, api.Scope, diags)
	m.Controls = controlsToState(ctx, mergeControls(controlsToBody(ctx, base.Controls, diags), api.Controls, diags), diags)
	m.Section = sectionValue(ctx, api.Section, diags)
	m.PolicyProfile = policyProfileValue(ctx, api.PolicyProfile, diags)
	return m
}

// scopeValueFromAPI converts the response scope into the generated ScopeValue.
// Every dimension is always present in the response; EntityRefs has already
// collapsed the API's read-expanded {id,name} objects back to plain id lists.
func scopeValueFromAPI(ctx context.Context, api shared.ScopeAPI, diags *diag.Diagnostics) gen.ScopeValue {
	attrTypes := gen.ScopeValue{}.AttributeTypes(ctx)

	dim := func(name string, vals map[string]attr.Value) attr.Value {
		t, ok := attrTypes[name].(basetypes.ObjectType)
		if !ok {
			diags.AddError("Error reading Security Rule", "scope."+name+" is not an object type")
			return types.ObjectNull(nil)
		}
		o, d := types.ObjectValue(t.AttrTypes, vals)
		diags.Append(d...)
		return o
	}

	v, d := gen.NewScopeValue(attrTypes, map[string]attr.Value{
		"device_groups": dim("device_groups", map[string]attr.Value{
			"device_groups": shared.StringList(api.DeviceGroups.DeviceGroups),
			"is_any":        types.BoolValue(api.DeviceGroups.IsAny),
		}),
		"locations": dim("locations", map[string]attr.Value{
			"locations": shared.StringList(api.Locations.Locations),
			"is_any":    types.BoolValue(api.Locations.IsAny),
		}),
		"private_ips": dim("private_ips", map[string]attr.Value{
			"private_ips": shared.StringList(api.PrivateIps.PrivateIps),
			"is_any":      types.BoolValue(api.PrivateIps.IsAny),
		}),
		"public_ips": dim("public_ips", map[string]attr.Value{
			"public_ips": shared.StringList(api.PublicIps.PublicIps),
			"is_any":     types.BoolValue(api.PublicIps.IsAny),
		}),
		"users": dim("users", map[string]attr.Value{
			"users":       shared.StringList(api.Users.Users),
			"user_groups": shared.StringList(api.Users.UserGroups),
			"is_any":      types.BoolValue(api.Users.IsAny),
		}),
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
