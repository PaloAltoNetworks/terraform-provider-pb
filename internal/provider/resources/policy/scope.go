// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
)

// Scope is who and where a rule applies to: five independent dimensions, each
// either an explicit list or "any".
//
// It is modelled as three types, deliberately — the same split core.Definition
// makes for the resource as a whole:
//
//	ScopePlan  decoded from the plan; framework types, so it can hold unknown
//	ScopeBody  the request payload; plain Go types
//	ScopeAPI   the response; tolerant of read-expanded entity refs
//
// One struct cannot serve the first two. Every scope attribute is
// Optional+Computed, so an unconfigured one is unknown in the plan, and unknown
// does not fit in a []string.
//
// The conversions take their attribute types from the caller's schema rather
// than naming a generated package, so the resource and both data sources share
// one implementation — see core/object.go.

// ScopePlan is the plan-side scope.
type ScopePlan struct {
	DeviceGroups basetypes.ObjectValue `tfsdk:"device_groups"`
	Locations    basetypes.ObjectValue `tfsdk:"locations"`
	PrivateIps   basetypes.ObjectValue `tfsdk:"private_ips"`
	PublicIps    basetypes.ObjectValue `tfsdk:"public_ips"`
	Users        basetypes.ObjectValue `tfsdk:"users"`
}

type deviceGroupsPlan struct {
	DeviceGroups types.List `tfsdk:"device_groups"`
	IsAny        types.Bool `tfsdk:"is_any"`
}

type locationsPlan struct {
	Locations types.List `tfsdk:"locations"`
	IsAny     types.Bool `tfsdk:"is_any"`
}

type privateIpsPlan struct {
	PrivateIps types.List `tfsdk:"private_ips"`
	IsAny      types.Bool `tfsdk:"is_any"`
}

type publicIpsPlan struct {
	PublicIps types.List `tfsdk:"public_ips"`
	IsAny     types.Bool `tfsdk:"is_any"`
}

type usersPlan struct {
	Users      types.List `tfsdk:"users"`
	UserGroups types.List `tfsdk:"user_groups"`
	IsAny      types.Bool `tfsdk:"is_any"`
}

// ScopeBody is the request-body scope.
type ScopeBody struct {
	DeviceGroups *DeviceGroupsBody `json:"deviceGroups,omitempty"`
	Locations    *LocationsBody    `json:"locations,omitempty"`
	PrivateIps   *PrivateIpsBody   `json:"privateIps,omitempty"`
	PublicIps    *PublicIpsBody    `json:"publicIps,omitempty"`
	Users        *UsersBody        `json:"users,omitempty"`
}

type DeviceGroupsBody struct {
	DeviceGroups []string `json:"deviceGroups,omitempty"`
	IsAny        *bool    `json:"isAny,omitempty"`
}

type LocationsBody struct {
	Locations []string `json:"locations,omitempty"`
	IsAny     *bool    `json:"isAny,omitempty"`
}

type PrivateIpsBody struct {
	PrivateIps []string `json:"privateIps,omitempty"`
	IsAny      *bool    `json:"isAny,omitempty"`
}

type PublicIpsBody struct {
	PublicIps []string `json:"publicIps,omitempty"`
	IsAny     *bool    `json:"isAny,omitempty"`
}

type UsersBody struct {
	Users      []string `json:"users,omitempty"`
	UserGroups []string `json:"userGroups,omitempty"`
	IsAny      *bool    `json:"isAny,omitempty"`
}

// ScopeAPI is the response scope. Every dimension is always returned.
type ScopeAPI struct {
	DeviceGroups DeviceGroupsAPI `json:"deviceGroups"`
	Locations    LocationsAPI    `json:"locations"`
	PrivateIps   PrivateIpsAPI   `json:"privateIps"`
	PublicIps    PublicIpsAPI    `json:"publicIps"`
	Users        UsersAPI        `json:"users"`
}

type DeviceGroupsAPI struct {
	DeviceGroups EntityRefs `json:"deviceGroups"`
	IsAny        bool       `json:"isAny"`
}

type LocationsAPI struct {
	Locations EntityRefs `json:"locations"`
	IsAny     bool       `json:"isAny"`
}

type PrivateIpsAPI struct {
	PrivateIps EntityRefs `json:"privateIps"`
	IsAny      bool       `json:"isAny"`
}

type PublicIpsAPI struct {
	PublicIps EntityRefs `json:"publicIps"`
	IsAny     bool       `json:"isAny"`
}

type UsersAPI struct {
	Users      EntityRefs `json:"users"`
	UserGroups EntityRefs `json:"userGroups"`
	IsAny      bool       `json:"isAny"`
}

// ScopeToBody converts a planned scope into the request payload. A dimension the
// practitioner did not configure is null or unknown and is omitted entirely.
func ScopeToBody(ctx context.Context, scope basetypes.ObjectValue, diags *diag.Diagnostics) *ScopeBody {
	if scope.IsNull() || scope.IsUnknown() {
		return nil
	}
	var p ScopePlan
	diags.Append(scope.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return nil
	}
	var b ScopeBody

	if set(p.DeviceGroups) {
		var d deviceGroupsPlan
		diags.Append(p.DeviceGroups.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		b.DeviceGroups = &DeviceGroupsBody{
			DeviceGroups: core.StringsFrom(ctx, d.DeviceGroups, diags),
			IsAny:        core.OptionalBool(d.IsAny),
		}
	}
	if set(p.Locations) {
		var d locationsPlan
		diags.Append(p.Locations.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		b.Locations = &LocationsBody{
			Locations: core.StringsFrom(ctx, d.Locations, diags),
			IsAny:     core.OptionalBool(d.IsAny),
		}
	}
	if set(p.PrivateIps) {
		var d privateIpsPlan
		diags.Append(p.PrivateIps.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		b.PrivateIps = &PrivateIpsBody{
			PrivateIps: core.StringsFrom(ctx, d.PrivateIps, diags),
			IsAny:      core.OptionalBool(d.IsAny),
		}
	}
	if set(p.PublicIps) {
		var d publicIpsPlan
		diags.Append(p.PublicIps.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		b.PublicIps = &PublicIpsBody{
			PublicIps: core.StringsFrom(ctx, d.PublicIps, diags),
			IsAny:     core.OptionalBool(d.IsAny),
		}
	}
	if set(p.Users) {
		var d usersPlan
		diags.Append(p.Users.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		b.Users = &UsersBody{
			Users:      core.StringsFrom(ctx, d.Users, diags),
			UserGroups: core.StringsFrom(ctx, d.UserGroups, diags),
			IsAny:      core.OptionalBool(d.IsAny),
		}
	}

	return &b
}

func set(o basetypes.ObjectValue) bool { return !o.IsNull() && !o.IsUnknown() }

// ScopeToState builds the state scope from a response, using attrTypes — the
// caller's own declared types — so one implementation serves the resource and
// both data sources.
func ScopeToState(ctx context.Context, api ScopeAPI, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	dimension := func(name string, row map[string]attr.Value) attr.Value {
		v, d := types.ObjectValue(core.NestedAttrs(attrTypes, name), row)
		diags.Append(d...)
		return v
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"device_groups": dimension("device_groups", map[string]attr.Value{
			"device_groups": core.StringList(api.DeviceGroups.DeviceGroups),
			"is_any":        types.BoolValue(api.DeviceGroups.IsAny),
		}),
		"locations": dimension("locations", map[string]attr.Value{
			"locations": core.StringList(api.Locations.Locations),
			"is_any":    types.BoolValue(api.Locations.IsAny),
		}),
		"private_ips": dimension("private_ips", map[string]attr.Value{
			"private_ips": core.StringList(api.PrivateIps.PrivateIps),
			"is_any":      types.BoolValue(api.PrivateIps.IsAny),
		}),
		"public_ips": dimension("public_ips", map[string]attr.Value{
			"public_ips": core.StringList(api.PublicIps.PublicIps),
			"is_any":     types.BoolValue(api.PublicIps.IsAny),
		}),
		"users": dimension("users", map[string]attr.Value{
			"users":       core.StringList(api.Users.Users),
			"user_groups": core.StringList(api.Users.UserGroups),
			"is_any":      types.BoolValue(api.Users.IsAny),
		}),
	})
	diags.Append(d...)
	return v
}
