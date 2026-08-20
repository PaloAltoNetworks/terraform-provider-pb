// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// Scope is modelled as three separate types, deliberately:
//
//	ScopePlan  — decoded from the plan; framework types, so it can hold unknown
//	ScopeBody  — the JSON request payload; plain Go types
//	ScopeAPI   — the JSON response; tolerant of read-expanded entity refs
//
// One struct cannot serve the first two. Every scope attribute is
// Optional+Computed, so an unconfigured one is *unknown* in the plan, and unknown
// does not fit in a []string or *bool — the decode fails outright. Giving a single
// struct both tfsdk and json tags forces exactly that collision, so the plan side
// keeps framework types and an explicit conversion produces the wire body.

// ScopePlan is the plan-side scope: framework types throughout.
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

// ScopeBody is the request-body scope, sent with camelCase JSON keys.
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

// ScopeToBody converts a planned scope object into the wire body. A dimension the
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
	opts := basetypes.ObjectAsOptions{}

	if isSet(p.DeviceGroups) {
		var d deviceGroupsPlan
		diags.Append(p.DeviceGroups.As(ctx, &d, opts)...)
		b.DeviceGroups = &DeviceGroupsBody{
			DeviceGroups: stringSlice(ctx, d.DeviceGroups, diags),
			IsAny:        boolPtr(d.IsAny),
		}
	}
	if isSet(p.Locations) {
		var d locationsPlan
		diags.Append(p.Locations.As(ctx, &d, opts)...)
		b.Locations = &LocationsBody{
			Locations: stringSlice(ctx, d.Locations, diags),
			IsAny:     boolPtr(d.IsAny),
		}
	}
	if isSet(p.PrivateIps) {
		var d privateIpsPlan
		diags.Append(p.PrivateIps.As(ctx, &d, opts)...)
		b.PrivateIps = &PrivateIpsBody{
			PrivateIps: stringSlice(ctx, d.PrivateIps, diags),
			IsAny:      boolPtr(d.IsAny),
		}
	}
	if isSet(p.PublicIps) {
		var d publicIpsPlan
		diags.Append(p.PublicIps.As(ctx, &d, opts)...)
		b.PublicIps = &PublicIpsBody{
			PublicIps: stringSlice(ctx, d.PublicIps, diags),
			IsAny:     boolPtr(d.IsAny),
		}
	}
	if isSet(p.Users) {
		var d usersPlan
		diags.Append(p.Users.As(ctx, &d, opts)...)
		b.Users = &UsersBody{
			Users:      stringSlice(ctx, d.Users, diags),
			UserGroups: stringSlice(ctx, d.UserGroups, diags),
			IsAny:      boolPtr(d.IsAny),
		}
	}
	return &b
}

func isSet(o basetypes.ObjectValue) bool { return !o.IsNull() && !o.IsUnknown() }

func boolPtr(b types.Bool) *bool {
	if b.IsNull() || b.IsUnknown() {
		return nil
	}
	v := b.ValueBool()
	return &v
}

func stringSlice(ctx context.Context, l types.List, diags *diag.Diagnostics) []string {
	if l.IsNull() || l.IsUnknown() {
		return nil
	}
	var out []string
	diags.Append(l.ElementsAs(ctx, &out, false)...)
	return out
}

// ScopeAPI is the typed GET response scope. Every dimension is always returned.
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
