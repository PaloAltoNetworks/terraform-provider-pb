// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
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

	m.Scope = signInScopeToState(ctx, api.Scope, diags)
	m.Section = signInSectionToState(ctx, api.Section, diags)

	// positioning is write-only: the API never returns it, so state keeps whatever
	// was configured (already carried in base).

	return m
}

// signInScopeToState converts the response scope into this resource's generated
// ScopeValue. Every dimension is always present in the response; EntityRefs has
// already collapsed read-expanded {id,name} objects back to plain id lists.
//
// This mirrors scopeToState in security_rule_response.go: the shape is identical,
// but each resource has its own generated package and therefore its own types.
func signInScopeToState(ctx context.Context, api shared.ScopeAPI, diags *diag.Diagnostics) gen.ScopeValue {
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

func signInSectionToState(ctx context.Context, s *shared.RuleSection, diags *diag.Diagnostics) gen.SectionValue {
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
