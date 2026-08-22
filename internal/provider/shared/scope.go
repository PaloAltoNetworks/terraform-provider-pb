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

// ScopeToBody converts a planned scope object into the request body. A dimension
// the practitioner did not configure is null or unknown and is omitted entirely.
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

	if !p.DeviceGroups.IsNull() && !p.DeviceGroups.IsUnknown() {
		var d deviceGroupsPlan
		diags.Append(p.DeviceGroups.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		out := &DeviceGroupsBody{}
		if !d.IsAny.IsNull() && !d.IsAny.IsUnknown() {
			v := d.IsAny.ValueBool()
			out.IsAny = &v
		}
		if !d.DeviceGroups.IsNull() && !d.DeviceGroups.IsUnknown() {
			diags.Append(d.DeviceGroups.ElementsAs(ctx, &out.DeviceGroups, false)...)
		}
		b.DeviceGroups = out
	}

	if !p.Locations.IsNull() && !p.Locations.IsUnknown() {
		var d locationsPlan
		diags.Append(p.Locations.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		out := &LocationsBody{}
		if !d.IsAny.IsNull() && !d.IsAny.IsUnknown() {
			v := d.IsAny.ValueBool()
			out.IsAny = &v
		}
		if !d.Locations.IsNull() && !d.Locations.IsUnknown() {
			diags.Append(d.Locations.ElementsAs(ctx, &out.Locations, false)...)
		}
		b.Locations = out
	}

	if !p.PrivateIps.IsNull() && !p.PrivateIps.IsUnknown() {
		var d privateIpsPlan
		diags.Append(p.PrivateIps.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		out := &PrivateIpsBody{}
		if !d.IsAny.IsNull() && !d.IsAny.IsUnknown() {
			v := d.IsAny.ValueBool()
			out.IsAny = &v
		}
		if !d.PrivateIps.IsNull() && !d.PrivateIps.IsUnknown() {
			diags.Append(d.PrivateIps.ElementsAs(ctx, &out.PrivateIps, false)...)
		}
		b.PrivateIps = out
	}

	if !p.PublicIps.IsNull() && !p.PublicIps.IsUnknown() {
		var d publicIpsPlan
		diags.Append(p.PublicIps.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		out := &PublicIpsBody{}
		if !d.IsAny.IsNull() && !d.IsAny.IsUnknown() {
			v := d.IsAny.ValueBool()
			out.IsAny = &v
		}
		if !d.PublicIps.IsNull() && !d.PublicIps.IsUnknown() {
			diags.Append(d.PublicIps.ElementsAs(ctx, &out.PublicIps, false)...)
		}
		b.PublicIps = out
	}

	if !p.Users.IsNull() && !p.Users.IsUnknown() {
		var d usersPlan
		diags.Append(p.Users.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		out := &UsersBody{}
		if !d.IsAny.IsNull() && !d.IsAny.IsUnknown() {
			v := d.IsAny.ValueBool()
			out.IsAny = &v
		}
		if !d.Users.IsNull() && !d.Users.IsUnknown() {
			diags.Append(d.Users.ElementsAs(ctx, &out.Users, false)...)
		}
		if !d.UserGroups.IsNull() && !d.UserGroups.IsUnknown() {
			diags.Append(d.UserGroups.ElementsAs(ctx, &out.UserGroups, false)...)
		}
		b.Users = out
	}

	return &b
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
