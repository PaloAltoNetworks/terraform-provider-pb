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
	Priority      int64               `json:"priority"`
	Section       *shared.RuleSection `json:"section"`
	PolicyProfile *shared.RuleSection `json:"policyProfile"`
	Controls      *controlsBody       `json:"controls"`
}

// stateFromAPI builds resource state from the API response, starting from base
// (the plan on create/update, prior state on read) so attributes the response does
// not carry keep their existing value.
func stateFromAPI(ctx context.Context, api securityRuleAPIResponse, base gen.SecurityRuleModel, diags *diag.Diagnostics) gen.SecurityRuleModel {
	m := base

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.Mode = types.StringValue(api.Mode)
	m.Priority = types.Int64Value(api.Priority)

	// The API returns an unset description as "" rather than omitting it. Mapped
	// straight through, an unconfigured (null) description would plan as a change
	// to "" on every run.
	if api.Description == nil || *api.Description == "" {
		m.Description = types.StringNull()
	} else {
		m.Description = types.StringValue(*api.Description)
	}

	m.Scope = scopeToState(ctx, api.Scope, diags)
	m.Section = sectionToState(ctx, api.Section, diags)
	m.PolicyProfile = policyProfileToState(ctx, api.PolicyProfile, diags)

	// positioning is write-only: the API never returns it, so state keeps whatever
	// was configured (already carried in base).

	// controlsToState takes both what was sent and what came back: the API accepts
	// some fields it never echoes, so a response-only view would null them.
	sent := controlsToBody(ctx, base.Controls, diags)
	m.Controls = securityControlsValue(ctx, sent, api.Controls, diags)

	return m
}

// scopeToState converts the response scope into the generated ScopeValue. Every
// dimension is always present in the response; EntityRefs has already collapsed
// the API's read-expanded {id,name} objects back to plain id lists.
func scopeToState(ctx context.Context, api shared.ScopeAPI, diags *diag.Diagnostics) gen.ScopeValue {
	deviceGroups, d := types.ObjectValue(
		gen.DeviceGroupsValue{}.AttributeTypes(ctx),
		map[string]attr.Value{
			"device_groups": stringsToState(api.DeviceGroups.DeviceGroups, diags),
			"is_any":        types.BoolValue(api.DeviceGroups.IsAny),
		})
	diags.Append(d...)

	locations, d := types.ObjectValue(
		gen.LocationsValue{}.AttributeTypes(ctx),
		map[string]attr.Value{
			"locations": stringsToState(api.Locations.Locations, diags),
			"is_any":    types.BoolValue(api.Locations.IsAny),
		})
	diags.Append(d...)

	privateIps, d := types.ObjectValue(
		gen.PrivateIpsValue{}.AttributeTypes(ctx),
		map[string]attr.Value{
			"private_ips": stringsToState(api.PrivateIps.PrivateIps, diags),
			"is_any":      types.BoolValue(api.PrivateIps.IsAny),
		})
	diags.Append(d...)

	publicIps, d := types.ObjectValue(
		gen.PublicIpsValue{}.AttributeTypes(ctx),
		map[string]attr.Value{
			"public_ips": stringsToState(api.PublicIps.PublicIps, diags),
			"is_any":     types.BoolValue(api.PublicIps.IsAny),
		})
	diags.Append(d...)

	users, d := types.ObjectValue(
		gen.UsersValue{}.AttributeTypes(ctx),
		map[string]attr.Value{
			"users":       stringsToState(api.Users.Users, diags),
			"user_groups": stringsToState(api.Users.UserGroups, diags),
			"is_any":      types.BoolValue(api.Users.IsAny),
		})
	diags.Append(d...)

	v, d := gen.NewScopeValue(gen.ScopeValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"device_groups": deviceGroups,
		"locations":     locations,
		"private_ips":   privateIps,
		"public_ips":    publicIps,
		"users":         users,
	})
	diags.Append(d...)
	return v
}

func sectionToState(ctx context.Context, s *shared.RuleSection, diags *diag.Diagnostics) gen.SectionValue {
	if s == nil {
		return gen.NewSectionValueNull()
	}
	id := types.StringNull()
	if s.Id != nil {
		id = types.StringValue(*s.Id)
	}
	name := types.StringNull()
	if s.Name != nil {
		name = types.StringValue(*s.Name)
	}
	v, d := gen.NewSectionValue(gen.SectionValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"id":   id,
		"name": name,
	})
	diags.Append(d...)
	return v
}

func policyProfileToState(ctx context.Context, s *shared.RuleSection, diags *diag.Diagnostics) gen.PolicyProfileValue {
	if s == nil {
		return gen.NewPolicyProfileValueNull()
	}
	id := types.StringNull()
	if s.Id != nil {
		id = types.StringValue(*s.Id)
	}
	name := types.StringNull()
	if s.Name != nil {
		name = types.StringValue(*s.Name)
	}
	v, d := gen.NewPolicyProfileValue(gen.PolicyProfileValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"id":   id,
		"name": name,
	})
	diags.Append(d...)
	return v
}

// stringsToState converts a list of ids from the response into a state list.
func stringsToState(values []string, diags *diag.Diagnostics) types.List {
	if values == nil {
		return types.ListNull(types.StringType)
	}
	elems := make([]attr.Value, 0, len(values))
	for _, s := range values {
		elems = append(elems, types.StringValue(s))
	}
	v, d := types.ListValue(types.StringType, elems)
	diags.Append(d...)
	return v
}

// securityControlsValue wraps the shared controls conversion in the resource's
// generated type. The data source does the same with its own.
func securityControlsValue(ctx context.Context, sent, got *controlsBody, diags *diag.Diagnostics) gen.ControlsValue {
	attrTypes := gen.ControlsValue{}.AttributeTypes(ctx)
	obj := controlsToState(ctx, sent, got, attrTypes, diags)
	if obj.IsNull() {
		return gen.NewControlsValueNull()
	}
	v, d := gen.NewControlsValue(attrTypes, obj.Attributes())
	diags.Append(d...)
	return v
}
