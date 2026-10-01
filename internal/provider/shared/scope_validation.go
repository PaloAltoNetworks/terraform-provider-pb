// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// ValidateScope rejects a dimension that says "any" while also naming ids.
//
// The two mean opposite things and the API keeps only one of them, so a
// configuration holding both is a mistake worth reporting rather than
// resolving. Call it from the resource's ValidateConfig; it reads the
// configuration and never alters the plan.
//
// One block per dimension, like the rest of this file. A table driving a loop
// would be shorter, but it would restate which lists each dimension carries —
// something the plan structs above already say — and nothing would keep the two
// in step.
func ValidateScope(ctx context.Context, scope basetypes.ObjectValue, diags *diag.Diagnostics) {
	if scope.IsNull() || scope.IsUnknown() {
		return
	}
	attrs := scope.Attributes()

	if d, ok := dimension(attrs, "device_groups"); ok {
		var p deviceGroupsPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.DeviceGroups, "device_groups", "device_groups", diags)
		}
	}

	if d, ok := dimension(attrs, "locations"); ok {
		var p locationsPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.Locations, "locations", "locations", diags)
		}
	}

	if d, ok := dimension(attrs, "private_ips"); ok {
		var p privateIpsPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.PrivateIps, "private_ips", "private_ips", diags)
		}
	}

	if d, ok := dimension(attrs, "public_ips"); ok {
		var p publicIpsPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.PublicIps, "public_ips", "public_ips", diags)
		}
	}

	if d, ok := dimension(attrs, "users"); ok {
		var p usersPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.Users, "users", "users", diags)
			rejectIds(p.UserGroups, "users", "user_groups", diags)
		}
	}
}

// dimension returns the named dimension when the practitioner configured it.
func dimension(attrs map[string]attr.Value, name string) (basetypes.ObjectValue, bool) {
	o, ok := attrs[name].(basetypes.ObjectValue)
	if !ok || o.IsNull() || o.IsUnknown() {
		return basetypes.ObjectValue{}, false
	}
	return o, true
}

// isAny is true only when the practitioner wrote it. Unknown says nothing yet.
func isAny(v types.Bool) bool {
	return !v.IsNull() && !v.IsUnknown() && v.ValueBool()
}

// rejectIds reports the conflict when the list actually holds ids. Null and
// unknown both count as none: unknown means the list came from a resource that
// does not exist yet, which says nothing about whether it conflicts.
func rejectIds(list types.List, dimension, attribute string, diags *diag.Diagnostics) {
	if list.IsNull() || list.IsUnknown() || len(list.Elements()) == 0 {
		return
	}
	diags.AddAttributeError(
		path.Root("scope").AtName(dimension),
		"Conflicting scope dimension",
		"scope."+dimension+" sets is_any = true and also lists "+attribute+
			". A dimension is either every entity or the ones named, not both.\n\n"+
			"Remove is_any to scope to the listed ids, or remove "+attribute+" to apply to all.",
	)
}
