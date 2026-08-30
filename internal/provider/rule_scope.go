// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// scope and section are the same shape on every rule, but the generator emits a
// separate copy of their types per resource and per data source. These build a
// plain object from the parent's declared attribute types, so one implementation
// serves them all; each caller wraps the result in its own generated type.
//
// Every scope dimension is always present in the response. EntityRefs has already
// collapsed read-expanded {id,name} objects back to plain id lists.

func scopeFromAPI(api shared.ScopeAPI, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	dimension := func(name string, row map[string]attr.Value) attr.Value {
		v, d := types.ObjectValue(childTypes(attrTypes, name), row)
		diags.Append(d...)
		return v
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"device_groups": dimension("device_groups", map[string]attr.Value{
			"device_groups": stringsToState(api.DeviceGroups.DeviceGroups, diags),
			"is_any":        types.BoolValue(api.DeviceGroups.IsAny),
		}),
		"locations": dimension("locations", map[string]attr.Value{
			"locations": stringsToState(api.Locations.Locations, diags),
			"is_any":    types.BoolValue(api.Locations.IsAny),
		}),
		"private_ips": dimension("private_ips", map[string]attr.Value{
			"private_ips": stringsToState(api.PrivateIps.PrivateIps, diags),
			"is_any":      types.BoolValue(api.PrivateIps.IsAny),
		}),
		"public_ips": dimension("public_ips", map[string]attr.Value{
			"public_ips": stringsToState(api.PublicIps.PublicIps, diags),
			"is_any":     types.BoolValue(api.PublicIps.IsAny),
		}),
		"users": dimension("users", map[string]attr.Value{
			"users":       stringsToState(api.Users.Users, diags),
			"user_groups": stringsToState(api.Users.UserGroups, diags),
			"is_any":      types.BoolValue(api.Users.IsAny),
		}),
	})
	diags.Append(d...)
	return v
}

// sectionFromAPI builds a {id, name} reference. A nil section — a rule at top
// level, in no section — gives a null object.
func sectionFromAPI(s *shared.RuleSection, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if s == nil {
		return types.ObjectNull(attrTypes)
	}
	id := types.StringNull()
	if s.Id != nil {
		id = types.StringValue(*s.Id)
	}
	name := types.StringNull()
	if s.Name != nil {
		name = types.StringValue(*s.Name)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"id":   id,
		"name": name,
	})
	diags.Append(d...)
	return v
}
