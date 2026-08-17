// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

// ScopeBody is the typed request-body scope, shared by all policy rule types.
// Populated via req.Config.Get and sent on the wire with camelCase JSON keys.
type ScopeBody struct {
	DeviceGroups *DeviceGroupsBody `tfsdk:"device_groups" json:"deviceGroups,omitempty"`
	Locations    *LocationsBody    `tfsdk:"locations" json:"locations,omitempty"`
	PrivateIps   *PrivateIpsBody   `tfsdk:"private_ips" json:"privateIps,omitempty"`
	PublicIps    *PublicIpsBody    `tfsdk:"public_ips" json:"publicIps,omitempty"`
	Users        *UsersBody        `tfsdk:"users" json:"users,omitempty"`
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
