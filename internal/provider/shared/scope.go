// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/customtypes"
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
	DeviceGroups types.Set  `tfsdk:"device_groups"`
	IsAny        types.Bool `tfsdk:"is_any"`
}

type locationsPlan struct {
	Locations types.Set  `tfsdk:"locations"`
	IsAny     types.Bool `tfsdk:"is_any"`
}

type privateIpsPlan struct {
	PrivateIps types.Set  `tfsdk:"private_ips"`
	IsAny      types.Bool `tfsdk:"is_any"`
}

type publicIpsPlan struct {
	PublicIps types.Set  `tfsdk:"public_ips"`
	IsAny     types.Bool `tfsdk:"is_any"`
}

type usersPlan struct {
	Users      types.Set  `tfsdk:"users"`
	UserGroups types.Set  `tfsdk:"user_groups"`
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
//
// The tfsdk tags are what ScopeToState runs on: with every membership
// attribute a set, the response maps straight onto the schema and reflection
// does the whole conversion.
type ScopeAPI struct {
	DeviceGroups DeviceGroupsAPI `json:"deviceGroups" tfsdk:"device_groups"`
	Locations    LocationsAPI    `json:"locations" tfsdk:"locations"`
	PrivateIps   PrivateIpsAPI   `json:"privateIps" tfsdk:"private_ips"`
	PublicIps    PublicIpsAPI    `json:"publicIps" tfsdk:"public_ips"`
	Users        UsersAPI        `json:"users" tfsdk:"users"`
}

type DeviceGroupsAPI struct {
	DeviceGroups EntityRefs `json:"deviceGroups" tfsdk:"device_groups"`
	IsAny        bool       `json:"isAny" tfsdk:"is_any"`
}

type LocationsAPI struct {
	Locations EntityRefs `json:"locations" tfsdk:"locations"`
	IsAny     bool       `json:"isAny" tfsdk:"is_any"`
}

type PrivateIpsAPI struct {
	PrivateIps EntityRefs `json:"privateIps" tfsdk:"private_ips"`
	IsAny      bool       `json:"isAny" tfsdk:"is_any"`
}

type PublicIpsAPI struct {
	PublicIps EntityRefs `json:"publicIps" tfsdk:"public_ips"`
	IsAny     bool       `json:"isAny" tfsdk:"is_any"`
}

type UsersAPI struct {
	Users      EntityRefs `json:"users" tfsdk:"users"`
	UserGroups EntityRefs `json:"userGroups" tfsdk:"user_groups"`
	IsAny      bool       `json:"isAny" tfsdk:"is_any"`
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
			DeviceGroups: core.StringsFromSet(ctx, d.DeviceGroups, diags),
			IsAny:        core.OptionalBool(d.IsAny),
		}
	}
	if set(p.Locations) {
		var d locationsPlan
		diags.Append(p.Locations.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		b.Locations = &LocationsBody{
			Locations: core.StringsFromSet(ctx, d.Locations, diags),
			IsAny:     core.OptionalBool(d.IsAny),
		}
	}
	if set(p.PrivateIps) {
		var d privateIpsPlan
		diags.Append(p.PrivateIps.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		b.PrivateIps = &PrivateIpsBody{
			PrivateIps: core.StringsFromSet(ctx, d.PrivateIps, diags),
			IsAny:      core.OptionalBool(d.IsAny),
		}
	}
	if set(p.PublicIps) {
		var d publicIpsPlan
		diags.Append(p.PublicIps.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		b.PublicIps = &PublicIpsBody{
			PublicIps: core.StringsFromSet(ctx, d.PublicIps, diags),
			IsAny:     core.OptionalBool(d.IsAny),
		}
	}
	if set(p.Users) {
		var d usersPlan
		diags.Append(p.Users.As(ctx, &d, basetypes.ObjectAsOptions{})...)
		b.Users = &UsersBody{
			Users:      core.StringsFromSet(ctx, d.Users, diags),
			UserGroups: core.StringsFromSet(ctx, d.UserGroups, diags),
			IsAny:      core.OptionalBool(d.IsAny),
		}
	}

	return &b
}

func set(o basetypes.ObjectValue) bool { return !o.IsNull() && !o.IsUnknown() }

// ScopeToState builds the state scope from a response, using attrTypes — the
// caller's own declared types — so one implementation serves the resource and
// both data sources.
//
// It takes no plan. Every membership attribute is a set, so the order the
// server returns is not a change and the response maps straight onto the
// schema: the tfsdk tags on ScopeAPI carry the whole conversion.
func ScopeToState(ctx context.Context, api ScopeAPI, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	obj, d := types.ObjectValueFrom(ctx, attrTypes, api)
	diags.Append(d...)
	if d.HasError() {
		return types.ObjectNull(attrTypes)
	}
	return obj
}

// ScopeToPlan resolves a configured scope into the value a read will report for
// it, so the plan and the state that follows it agree.
//
// Every dimension is Optional+Computed, so one the practitioner left out is
// unknown in the plan. The API never leaves a dimension unset — it answers with
// isAny true and an empty list — and filling that in here is what stops an
// unconfigured dimension from planning as "(known after apply)" on every run.
//
// The caller handles a scope that is itself null or unknown; this sees only a
// scope with something configured in it.
func ScopeToPlan(plan basetypes.ObjectValue, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	attrs := plan.Attributes()
	getAttributeAt := func(name string) basetypes.ObjectValue {
		o, _ := attrs[name].(basetypes.ObjectValue)
		return o
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"device_groups": deviceGroupsToPlan(getAttributeAt("device_groups"), attrTypes, diags),
		"locations":     locationsToPlan(getAttributeAt("locations"), attrTypes, diags),
		"private_ips":   privateIpsToPlan(getAttributeAt("private_ips"), attrTypes, diags),
		"public_ips":    publicIpsToPlan(getAttributeAt("public_ips"), attrTypes, diags),
		"users":         usersToPlan(getAttributeAt("users"), attrTypes, diags),
	})
	diags.Append(d...)
	return v
}

// scopeDimension assembles one dimension from plain attributes, taking the
// nested attribute types out of the scope's own declared types. It is the same
// construction ScopeToState makes, so a dimension is built identically whether
// it comes from a plan or from a response.
func scopeDimension(name string, attrTypes map[string]attr.Type, row map[string]attr.Value, diags *diag.Diagnostics) basetypes.ObjectValue {
	v, d := types.ObjectValue(core.NestedAttrs(attrTypes, name), row)
	diags.Append(d...)
	return v
}

func deviceGroupsToPlan(plan basetypes.ObjectValue, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	attrs := plan.Attributes()
	isAny, _ := attrs["is_any"].(basetypes.BoolValue)
	deviceGroups, _ := attrs["device_groups"].(basetypes.SetValue)

	if plan.IsNull() || plan.IsUnknown() {
		return scopeDimension("device_groups", attrTypes, map[string]attr.Value{
			"device_groups": types.SetValueMust(types.StringType, []attr.Value{}),
			"is_any":        types.BoolValue(true),
		}, diags)
	}
	if deviceGroups.Length(basetypes.CollectionLengthOptions{UnhandledNullAsZero: true, UnhandledUnknownAsZero: true}) > 0 {
		return scopeDimension("device_groups", attrTypes, map[string]attr.Value{
			"device_groups": deviceGroups,
			"is_any":        types.BoolValue(false),
		}, diags)
	}
	if isAny.ValueBool() {
		return scopeDimension("device_groups", attrTypes, map[string]attr.Value{
			"device_groups": types.SetValueMust(types.StringType, []attr.Value{}),
			"is_any":        types.BoolValue(true),
		}, diags)
	}
	return plan
}

func locationsToPlan(plan basetypes.ObjectValue, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	attrs := plan.Attributes()
	isAny, _ := attrs["is_any"].(basetypes.BoolValue)
	locations, _ := attrs["locations"].(basetypes.SetValue)

	if plan.IsNull() || plan.IsUnknown() {
		return scopeDimension("locations", attrTypes, map[string]attr.Value{
			"locations": types.SetValueMust(types.StringType, []attr.Value{}),
			"is_any":    types.BoolValue(true),
		}, diags)
	}
	if locations.Length(basetypes.CollectionLengthOptions{UnhandledNullAsZero: true, UnhandledUnknownAsZero: true}) > 0 {
		return scopeDimension("locations", attrTypes, map[string]attr.Value{
			"locations": locations,
			"is_any":    types.BoolValue(false),
		}, diags)
	}
	if isAny.ValueBool() {
		return scopeDimension("locations", attrTypes, map[string]attr.Value{
			"locations": types.SetValueMust(types.StringType, []attr.Value{}),
			"is_any":    types.BoolValue(true),
		}, diags)
	}
	return plan
}

func privateIpsToPlan(plan basetypes.ObjectValue, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	attrs := plan.Attributes()
	isAny, _ := attrs["is_any"].(basetypes.BoolValue)
	privateIps, _ := attrs["private_ips"].(basetypes.SetValue)

	if plan.IsNull() || plan.IsUnknown() {
		return scopeDimension("private_ips", attrTypes, map[string]attr.Value{
			"private_ips": types.SetValueMust(customtypes.CidrBlockType{}, []attr.Value{}),
			"is_any":      types.BoolValue(true),
		}, diags)
	}
	if privateIps.Length(basetypes.CollectionLengthOptions{UnhandledNullAsZero: true, UnhandledUnknownAsZero: true}) > 0 {
		return scopeDimension("private_ips", attrTypes, map[string]attr.Value{
			"private_ips": privateIps,
			"is_any":      types.BoolValue(false),
		}, diags)
	}
	if isAny.ValueBool() {
		return scopeDimension("private_ips", attrTypes, map[string]attr.Value{
			"private_ips": types.SetValueMust(customtypes.CidrBlockType{}, []attr.Value{}),
			"is_any":      types.BoolValue(true),
		}, diags)
	}
	return plan
}

func publicIpsToPlan(plan basetypes.ObjectValue, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	attrs := plan.Attributes()
	isAny, _ := attrs["is_any"].(basetypes.BoolValue)
	publicIps, _ := attrs["public_ips"].(basetypes.SetValue)

	if plan.IsNull() || plan.IsUnknown() {
		return scopeDimension("public_ips", attrTypes, map[string]attr.Value{
			"public_ips": types.SetValueMust(customtypes.CidrBlockType{}, []attr.Value{}),
			"is_any":     types.BoolValue(true),
		}, diags)
	}
	if publicIps.Length(basetypes.CollectionLengthOptions{UnhandledNullAsZero: true, UnhandledUnknownAsZero: true}) > 0 {
		return scopeDimension("public_ips", attrTypes, map[string]attr.Value{
			"public_ips": publicIps,
			"is_any":     types.BoolValue(false),
		}, diags)
	}
	if isAny.ValueBool() {
		return scopeDimension("public_ips", attrTypes, map[string]attr.Value{
			"public_ips": types.SetValueMust(customtypes.CidrBlockType{}, []attr.Value{}),
			"is_any":     types.BoolValue(true),
		}, diags)
	}
	return plan
}

func usersToPlan(plan basetypes.ObjectValue, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	attrs := plan.Attributes()
	isAny, _ := attrs["is_any"].(basetypes.BoolValue)
	users, _ := attrs["users"].(basetypes.SetValue)
	userGroups, _ := attrs["user_groups"].(basetypes.SetValue)

	opts := basetypes.CollectionLengthOptions{UnhandledNullAsZero: true, UnhandledUnknownAsZero: true}
	if plan.IsNull() || plan.IsUnknown() {
		return scopeDimension("users", attrTypes, map[string]attr.Value{
			"users":       types.SetValueMust(types.StringType, []attr.Value{}),
			"user_groups": types.SetValueMust(types.StringType, []attr.Value{}),
			"is_any":      types.BoolValue(true),
		}, diags)
	}
	if users.Length(opts)+userGroups.Length(opts) > 0 {
		// The API returns [] for the one that was not set, never null.
		if users.IsNull() || users.IsUnknown() {
			users = types.SetValueMust(types.StringType, []attr.Value{})
		}
		if userGroups.IsNull() || userGroups.IsUnknown() {
			userGroups = types.SetValueMust(types.StringType, []attr.Value{})
		}
		return scopeDimension("users", attrTypes, map[string]attr.Value{
			"users":       users,
			"user_groups": userGroups,
			"is_any":      types.BoolValue(false),
		}, diags)
	}
	if isAny.ValueBool() {
		return scopeDimension("users", attrTypes, map[string]attr.Value{
			"users":       types.SetValueMust(types.StringType, []attr.Value{}),
			"user_groups": types.SetValueMust(types.StringType, []attr.Value{}),
			"is_any":      types.BoolValue(true),
		}, diags)
	}
	return plan
}

// ResolveEchoedScope covers the server gap "Scope is echoed, not resolved": a dry run or write
// response repeats the request's scope, so a dimension the request left out is missing and a sent
// dimension lacks the empty lists GET adds. GET always returns all five dimensions, with isAny true
// exactly when the dimension has no members. Delete this when the response scope is built the way
// GET builds it.
func (s *ScopeAPI) ResolveEchoedScope() {
	s.DeviceGroups.DeviceGroups = orEmpty(s.DeviceGroups.DeviceGroups)
	s.DeviceGroups.IsAny = len(s.DeviceGroups.DeviceGroups) == 0

	s.Locations.Locations = orEmpty(s.Locations.Locations)
	s.Locations.IsAny = len(s.Locations.Locations) == 0

	s.PrivateIps.PrivateIps = orEmpty(s.PrivateIps.PrivateIps)
	s.PrivateIps.IsAny = len(s.PrivateIps.PrivateIps) == 0

	s.PublicIps.PublicIps = orEmpty(s.PublicIps.PublicIps)
	s.PublicIps.IsAny = len(s.PublicIps.PublicIps) == 0

	s.Users.Users = orEmpty(s.Users.Users)
	s.Users.UserGroups = orEmpty(s.Users.UserGroups)
	s.Users.IsAny = len(s.Users.Users) == 0 && len(s.Users.UserGroups) == 0
}

func orEmpty(refs EntityRefs) EntityRefs {
	if refs == nil {
		return EntityRefs{}
	}
	return refs
}
