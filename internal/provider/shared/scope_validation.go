// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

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
	requireDimension(attrs, diags)

	if d, ok := dimension(attrs, "device_groups"); ok {
		var p deviceGroupsPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.DeviceGroups, "device_groups", "device_groups", diags)
		}
		requireIds(p.IsAny, "device_groups", "device group", diags, p.DeviceGroups)
		limitIds(p.DeviceGroups, "device_groups", "device_groups", diags)
	}

	if d, ok := dimension(attrs, "locations"); ok {
		var p locationsPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.Locations, "locations", "locations", diags)
		}
		requireIds(p.IsAny, "locations", "location", diags, p.Locations)
		limitIds(p.Locations, "locations", "locations", diags)
	}

	if d, ok := dimension(attrs, "private_ips"); ok {
		var p privateIpsPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.PrivateIps, "private_ips", "private_ips", diags)
		}
		requireIds(p.IsAny, "private_ips", "private IP", diags, p.PrivateIps)
		limitIds(p.PrivateIps, "private_ips", "private_ips", diags)
		validateIps(p.PrivateIps, "private_ips", wantPrivate, diags)
	}

	if d, ok := dimension(attrs, "public_ips"); ok {
		var p publicIpsPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.PublicIps, "public_ips", "public_ips", diags)
		}
		requireIds(p.IsAny, "public_ips", "public IP", diags, p.PublicIps)
		limitIds(p.PublicIps, "public_ips", "public_ips", diags)
		validateIps(p.PublicIps, "public_ips", wantPublic, diags)
	}

	if d, ok := dimension(attrs, "users"); ok {
		var p usersPlan
		diags.Append(d.As(ctx, &p, basetypes.ObjectAsOptions{})...)
		if isAny(p.IsAny) {
			rejectIds(p.Users, "users", "users", diags)
			rejectIds(p.UserGroups, "users", "user_groups", diags)
		}
		requireIds(p.IsAny, "users", "user or user group", diags, p.Users, p.UserGroups)
		limitIds(p.Users, "users", "users", diags)
		limitIds(p.UserGroups, "users", "user_groups", diags)
	}
}

// requireDimension reports a scope that names no dimension at all. The spec
// marks scope minProperties: 1, which the generator does not translate, so
// nothing else catches it. An unknown dimension may yet be configured, so a
// scope holding one is left alone.
func requireDimension(attrs map[string]attr.Value, diags *diag.Diagnostics) {
	for _, v := range attrs {
		o, ok := v.(basetypes.ObjectValue)
		if !ok || !o.IsNull() {
			return
		}
	}
	diags.AddAttributeError(
		path.Root("scope"),
		"Empty scope",
		"scope is set but configures no dimension. Remove it to apply the rule "+
			"everywhere, or configure at least one of users, device_groups, "+
			"locations, public_ips or private_ips.",
	)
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

// maxScopeItems mirrors the server's cap on a single scope list.
const maxScopeItems = 1000

// Which half of the address space a list accepts.
const (
	wantPublic  = false
	wantPrivate = true
)

// requireIds reports a dimension pinned to is_any = false that names nothing.
// It would match no one, and the API rejects it. Skipped while any list is
// still unknown, since its contents may yet turn out to be non-empty.
func requireIds(isAnyValue types.Bool, dimension, noun string, diags *diag.Diagnostics, lists ...types.List) {
	if isAnyValue.IsNull() || isAnyValue.IsUnknown() || isAnyValue.ValueBool() {
		return
	}
	for _, l := range lists {
		if l.IsUnknown() {
			return
		}
		if !l.IsNull() && len(l.Elements()) > 0 {
			return
		}
	}
	diags.AddAttributeError(
		path.Root("scope").AtName(dimension),
		"Empty scope dimension",
		"scope."+dimension+" sets is_any = false but names no "+noun+
			", so it would match nothing.\n\nName at least one, or set is_any = true to apply to all.",
	)
}

// limitIds reports a list longer than the server accepts.
func limitIds(list types.List, dimension, attribute string, diags *diag.Diagnostics) {
	if list.IsNull() || list.IsUnknown() || len(list.Elements()) <= maxScopeItems {
		return
	}
	diags.AddAttributeError(
		path.Root("scope").AtName(dimension),
		"Too many scope entries",
		fmt.Sprintf("scope.%s.%s holds %d entries. The API accepts at most %d.",
			dimension, attribute, len(list.Elements()), maxScopeItems),
	)
}

// validateIps reports addresses the API will not store: anything that is not
// IPv4, a prefix outside /8../32, an address on the wrong side of the
// public/private split, or a repeat of one already in the same list.
func validateIps(list types.List, dimension string, private bool, diags *diag.Diagnostics) {
	if list.IsNull() || list.IsUnknown() {
		return
	}
	seen := make(map[string]struct{}, len(list.Elements()))

	for _, e := range list.Elements() {
		v, ok := e.(types.String)
		if !ok || v.IsNull() || v.IsUnknown() {
			continue
		}
		raw := v.ValueString()

		addr, bits, err := parseIPv4(raw)
		if err != nil {
			addIPError(dimension, raw, err.Error(), diags)
			continue
		}
		if bits < minSubnet || bits > maxSubnet {
			addIPError(dimension, raw, fmt.Sprintf("a prefix length of /%d is outside /%d../%d",
				bits, minSubnet, maxSubnet), diags)
			continue
		}
		if addr.IsPrivate() != private {
			side, want := "private", "public_ips"
			if private {
				side, want = "public", "private_ips"
			}
			addIPError(dimension, raw, "it is a "+side+" address; put it in "+want, diags)
			continue
		}
		if _, dup := seen[addr.String()]; dup {
			addIPError(dimension, raw, "it is listed more than once", diags)
			continue
		}
		seen[addr.String()] = struct{}{}
	}
}

const (
	minSubnet = 8
	maxSubnet = 32
)

// parseIPv4 accepts a bare IPv4 address or IPv4 CIDR, returning the address and
// its prefix length. A bare address is treated as /32, as the API does.
func parseIPv4(raw string) (netip.Addr, int, error) {
	if strings.Contains(raw, "/") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Addr{}, 0, errors.New("it is not a valid IPv4 CIDR")
		}
		if !prefix.Addr().Is4() {
			return netip.Addr{}, 0, errors.New("only IPv4 is supported")
		}
		return prefix.Addr(), prefix.Bits(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, 0, errors.New("it is not a valid IPv4 address")
	}
	if !addr.Is4() {
		return netip.Addr{}, 0, errors.New("only IPv4 is supported")
	}
	return addr, maxSubnet, nil
}

func addIPError(dimension, raw, why string, diags *diag.Diagnostics) {
	diags.AddAttributeError(
		path.Root("scope").AtName(dimension),
		"Invalid IP address",
		"scope."+dimension+" lists "+strconv.Quote(raw)+": "+why+".",
	)
}
