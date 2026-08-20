// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import "context"

// ScopeBody is the typed request-body scope, shared by all policy rule types.
// Populated via req.Config.Get and sent on the wire with camelCase JSON keys.
type ScopeBody struct {
	DeviceGroups *DeviceGroupsBody `tfsdk:"device_groups" json:"deviceGroups,omitempty"`
	Locations    *LocationsBody    `tfsdk:"locations" json:"locations,omitempty"`
	PrivateIps   *PrivateIpsBody   `tfsdk:"private_ips" json:"privateIps,omitempty"`
	PublicIps    *PublicIpsBody    `tfsdk:"public_ips" json:"publicIps,omitempty"`
	Users        *UsersBody        `tfsdk:"users" json:"users,omitempty"`
}

// ToAPI converts user-configured ScopeBody to API ScopeAPI wire format.
// Handles nil pointers and empty lists by collapsing to empty arrays with isAny false.
func (b *ScopeBody) ToAPI() ScopeAPI {
	if b == nil {
		return ScopeAPI{
			DeviceGroups: DeviceGroupsAPI{},
			Locations:    LocationsAPI{},
			PrivateIps:   PrivateIpsAPI{},
			PublicIps:    PublicIpsAPI{},
			Users:        UsersAPI{},
		}
	}
	api := ScopeAPI{}

	if b.DeviceGroups != nil {
		api.DeviceGroups.DeviceGroups = EntityRefs(b.DeviceGroups.DeviceGroups)
		api.DeviceGroups.IsAny = b.DeviceGroups.IsAny != nil && *b.DeviceGroups.IsAny
	}
	if b.Locations != nil {
		api.Locations.Locations = EntityRefs(b.Locations.Locations)
		api.Locations.IsAny = b.Locations.IsAny != nil && *b.Locations.IsAny
	}
	if b.PrivateIps != nil {
		api.PrivateIps.PrivateIps = EntityRefs(b.PrivateIps.PrivateIps)
		api.PrivateIps.IsAny = b.PrivateIps.IsAny != nil && *b.PrivateIps.IsAny
	}
	if b.PublicIps != nil {
		api.PublicIps.PublicIps = EntityRefs(b.PublicIps.PublicIps)
		api.PublicIps.IsAny = b.PublicIps.IsAny != nil && *b.PublicIps.IsAny
	}
	if b.Users != nil {
		api.Users.Users = EntityRefs(b.Users.Users)
		api.Users.UserGroups = EntityRefs(b.Users.UserGroups)
		api.Users.IsAny = b.Users.IsAny != nil && *b.Users.IsAny
	}

	return api
}

type DeviceGroupsBody struct {
	DeviceGroups []string `tfsdk:"device_groups" json:"deviceGroups,omitempty"`
	IsAny        *bool    `tfsdk:"is_any" json:"isAny,omitempty"`
}

type LocationsBody struct {
	IsAny     *bool    `tfsdk:"is_any" json:"isAny,omitempty"`
	Locations []string `tfsdk:"locations" json:"locations,omitempty"`
}

type PrivateIpsBody struct {
	IsAny      *bool    `tfsdk:"is_any" json:"isAny,omitempty"`
	PrivateIps []string `tfsdk:"private_ips" json:"privateIps,omitempty"`
}

type PublicIpsBody struct {
	IsAny     *bool    `tfsdk:"is_any" json:"isAny,omitempty"`
	PublicIps []string `tfsdk:"public_ips" json:"publicIps,omitempty"`
}

type UsersBody struct {
	IsAny      *bool    `tfsdk:"is_any" json:"isAny,omitempty"`
	UserGroups []string `tfsdk:"user_groups" json:"userGroups,omitempty"`
	Users      []string `tfsdk:"users" json:"users,omitempty"`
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

// FromAPI converts API ScopeAPI response to state ScopeBody format.
func (a ScopeAPI) ToBody(ctx context.Context) *ScopeBody {
	return &ScopeBody{
		DeviceGroups: &DeviceGroupsBody{
			DeviceGroups: []string(a.DeviceGroups.DeviceGroups),
			IsAny:        &a.DeviceGroups.IsAny,
		},
		Locations: &LocationsBody{
			Locations: []string(a.Locations.Locations),
			IsAny:     &a.Locations.IsAny,
		},
		PrivateIps: &PrivateIpsBody{
			PrivateIps: []string(a.PrivateIps.PrivateIps),
			IsAny:      &a.PrivateIps.IsAny,
		},
		PublicIps: &PublicIpsBody{
			PublicIps: []string(a.PublicIps.PublicIps),
			IsAny:     &a.PublicIps.IsAny,
		},
		Users: &UsersBody{
			Users:      []string(a.Users.Users),
			UserGroups: []string(a.Users.UserGroups),
			IsAny:      &a.Users.IsAny,
		},
	}
}
