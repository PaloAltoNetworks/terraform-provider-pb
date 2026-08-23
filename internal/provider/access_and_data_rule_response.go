// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// accessAndDataRuleAPIResponse is the GET body. This rule has control_set rather
// than policy_profile; both are nullable {id,name} pairs.
type accessAndDataRuleAPIResponse struct {
	Id                  string                       `json:"id"`
	Name                string                       `json:"name"`
	Mode                string                       `json:"mode"`
	Description         *string                      `json:"description"`
	AuthenticationState *string                      `json:"authenticationState"`
	Scope               shared.ScopeAPI              `json:"scope"`
	Priority            int64                        `json:"priority"`
	Section             *shared.RuleSection          `json:"section"`
	ControlSet          *shared.RuleSection          `json:"controlSet"`
	Access              *accessDataAccessBody        `json:"access"`
	Applications        *accessDataApplicationsBody  `json:"applications"`
	Tracking            *accessDataTrackingBody      `json:"tracking"`
	DataControls        *accessDataDataControlsBody  `json:"dataControls"`
	LoginControls       *accessDataLoginControlsBody `json:"loginControls"`
}

// accessAndDataRuleStateFromAPI builds state from the response, starting from base
// (the plan on create/update, prior state on read) so attributes the response
// does not carry keep their existing value.
func accessAndDataRuleStateFromAPI(ctx context.Context, api accessAndDataRuleAPIResponse, base gen.AccessAndDataRuleModel, diags *diag.Diagnostics) gen.AccessAndDataRuleModel {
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
	if api.AuthenticationState == nil || *api.AuthenticationState == "" {
		m.AuthenticationState = types.StringNull()
	} else {
		m.AuthenticationState = types.StringValue(*api.AuthenticationState)
	}

	m.Scope = accessDataScopeToState(ctx, api.Scope, diags)
	m.Section = accessDataSectionToState(ctx, api.Section, diags)
	m.ControlSet = accessDataControlSetToState(ctx, api.ControlSet, diags)

	// positioning is write-only: the API never returns it, so state keeps whatever
	// was configured (already carried in base).

	// Each tree prefers the response and falls back to what was sent, since the
	// API accepts fields it does not echo.
	sentBody := accessAndDataRuleBodyFromPlan(ctx, base, diags)

	accessObj := accessDataAccessToState(ctx, sentBody.Access, api.Access, gen.AccessValue{}.AttributeTypes(ctx), diags)
	accessValue, d := gen.NewAccessValue(gen.AccessValue{}.AttributeTypes(ctx), accessObj.Attributes())
	diags.Append(d...)
	m.Access = accessValue

	appsObj := accessDataApplicationsToState(ctx, sentBody.Applications, api.Applications, gen.ApplicationsValue{}.AttributeTypes(ctx), diags)
	appsValue, d := gen.NewApplicationsValue(gen.ApplicationsValue{}.AttributeTypes(ctx), appsObj.Attributes())
	diags.Append(d...)
	m.Applications = appsValue

	trackingObj := accessDataTrackingToState(sentBody.Tracking, api.Tracking, gen.TrackingValue{}.AttributeTypes(ctx), diags)
	trackingValue, d := gen.NewTrackingValue(gen.TrackingValue{}.AttributeTypes(ctx), trackingObj.Attributes())
	diags.Append(d...)
	m.Tracking = trackingValue

	if sentBody.DataControls == nil && api.DataControls == nil {
		m.DataControls = gen.NewDataControlsValueNull()
	} else {
		obj := accessDataDataControlsToState(ctx, sentBody.DataControls, api.DataControls, gen.DataControlsValue{}.AttributeTypes(ctx), diags)
		v, dd := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), obj.Attributes())
		diags.Append(dd...)
		m.DataControls = v
	}

	if sentBody.LoginControls == nil && api.LoginControls == nil {
		m.LoginControls = gen.NewLoginControlsValueNull()
	} else {
		obj := accessDataLoginControlsToState(ctx, sentBody.LoginControls, api.LoginControls, gen.LoginControlsValue{}.AttributeTypes(ctx), diags)
		v, dd := gen.NewLoginControlsValue(gen.LoginControlsValue{}.AttributeTypes(ctx), obj.Attributes())
		diags.Append(dd...)
		m.LoginControls = v
	}

	return m
}

// accessDataScopeToState converts the response scope into this resource's
// generated ScopeValue.
func accessDataScopeToState(ctx context.Context, api shared.ScopeAPI, diags *diag.Diagnostics) gen.ScopeValue {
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

func accessDataSectionToState(ctx context.Context, s *shared.RuleSection, diags *diag.Diagnostics) gen.SectionValue {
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

func accessDataControlSetToState(ctx context.Context, s *shared.RuleSection, diags *diag.Diagnostics) gen.ControlSetValue {
	if s == nil {
		return gen.NewControlSetValueNull()
	}
	id := types.StringNull()
	if s.Id != nil {
		id = types.StringValue(*s.Id)
	}
	name := types.StringNull()
	if s.Name != nil {
		name = types.StringValue(*s.Name)
	}
	v, d := gen.NewControlSetValue(gen.ControlSetValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"id":   id,
		"name": name,
	})
	diags.Append(d...)
	return v
}
