// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

const maxScopeItems = 1000

// "any" and a list of ids mean opposite things and the API keeps only one, so a
// configuration holding both is reported rather than resolved. Unknown lists
// count as empty: they say nothing yet about a conflict.
func ValidateScope(ctx context.Context, scope basetypes.ObjectValue, diags *diag.Diagnostics) {
	if scope.IsNull() || scope.IsUnknown() {
		return
	}
	var plan ScopePlan
	d := scope.As(ctx, &plan, basetypes.ObjectAsOptions{})
	diags.Append(d...)
	if d.HasError() {
		return
	}
	deviceGroups := plan.DeviceGroups
	locations := plan.Locations
	privateIps := plan.PrivateIps
	publicIps := plan.PublicIps
	users := plan.Users

	// scope is minProperties: 1 in the spec, which the generator does not translate.
	if deviceGroups.IsNull() && locations.IsNull() && privateIps.IsNull() && publicIps.IsNull() && users.IsNull() {
		diags.AddAttributeError(path.Root("scope"), "Empty scope",
			"scope is set but configures no dimension. Remove it to apply the rule "+
				"everywhere, or configure at least one of users, device_groups, "+
				"locations, public_ips or private_ips.")
	}

	// --- device_groups ---
	if !deviceGroups.IsNull() && !deviceGroups.IsUnknown() {
		var p deviceGroupsPlan
		diags.Append(deviceGroups.As(ctx, &p, basetypes.ObjectAsOptions{})...)

		if p.IsAny.ValueBool() && !p.DeviceGroups.IsNull() && !p.DeviceGroups.IsUnknown() && len(p.DeviceGroups.Elements()) > 0 {
			diags.AddAttributeError(path.Root("scope").AtName("device_groups"), "Conflicting scope dimension",
				"scope.device_groups sets is_any = true and also lists device_groups. A dimension is either "+
					"every entity or the ones named, not both.\n\nRemove is_any to scope to the listed ids, "+
					"or remove device_groups to apply to all.")
		}
		if !p.IsAny.IsNull() && !p.IsAny.IsUnknown() && !p.IsAny.ValueBool() &&
			!p.DeviceGroups.IsUnknown() && len(p.DeviceGroups.Elements()) == 0 {
			diags.AddAttributeError(path.Root("scope").AtName("device_groups"), "Empty scope dimension",
				"scope.device_groups sets is_any = false but names no device group, so it would match "+
					"nothing.\n\nName at least one, or set is_any = true to apply to all.")
		}
		if !p.DeviceGroups.IsUnknown() && len(p.DeviceGroups.Elements()) > maxScopeItems {
			diags.AddAttributeError(path.Root("scope").AtName("device_groups"), "Too many scope entries",
				fmt.Sprintf("scope.device_groups.device_groups holds %d entries. The API accepts at most %d.",
					len(p.DeviceGroups.Elements()), maxScopeItems))
		}
	}

	// --- locations ---
	if !locations.IsNull() && !locations.IsUnknown() {
		var p locationsPlan
		diags.Append(locations.As(ctx, &p, basetypes.ObjectAsOptions{})...)

		if p.IsAny.ValueBool() && !p.Locations.IsNull() && !p.Locations.IsUnknown() && len(p.Locations.Elements()) > 0 {
			diags.AddAttributeError(path.Root("scope").AtName("locations"), "Conflicting scope dimension",
				"scope.locations sets is_any = true and also lists locations. A dimension is either "+
					"every entity or the ones named, not both.\n\nRemove is_any to scope to the listed ids, "+
					"or remove locations to apply to all.")
		}
		if !p.IsAny.IsNull() && !p.IsAny.IsUnknown() && !p.IsAny.ValueBool() &&
			!p.Locations.IsUnknown() && len(p.Locations.Elements()) == 0 {
			diags.AddAttributeError(path.Root("scope").AtName("locations"), "Empty scope dimension",
				"scope.locations sets is_any = false but names no location, so it would match "+
					"nothing.\n\nName at least one, or set is_any = true to apply to all.")
		}
		if !p.Locations.IsUnknown() && len(p.Locations.Elements()) > maxScopeItems {
			diags.AddAttributeError(path.Root("scope").AtName("locations"), "Too many scope entries",
				fmt.Sprintf("scope.locations.locations holds %d entries. The API accepts at most %d.",
					len(p.Locations.Elements()), maxScopeItems))
		}
	}

	// --- private_ips ---
	if !privateIps.IsNull() && !privateIps.IsUnknown() {
		var p privateIpsPlan
		diags.Append(privateIps.As(ctx, &p, basetypes.ObjectAsOptions{})...)

		if p.IsAny.ValueBool() && !p.PrivateIps.IsNull() && !p.PrivateIps.IsUnknown() && len(p.PrivateIps.Elements()) > 0 {
			diags.AddAttributeError(path.Root("scope").AtName("private_ips"), "Conflicting scope dimension",
				"scope.private_ips sets is_any = true and also lists private_ips. A dimension is either "+
					"every entity or the ones named, not both.\n\nRemove is_any to scope to the listed ids, "+
					"or remove private_ips to apply to all.")
		}
		if !p.IsAny.IsNull() && !p.IsAny.IsUnknown() && !p.IsAny.ValueBool() &&
			!p.PrivateIps.IsUnknown() && len(p.PrivateIps.Elements()) == 0 {
			diags.AddAttributeError(path.Root("scope").AtName("private_ips"), "Empty scope dimension",
				"scope.private_ips sets is_any = false but names no private IP, so it would match "+
					"nothing.\n\nName at least one, or set is_any = true to apply to all.")
		}
		if !p.PrivateIps.IsUnknown() && len(p.PrivateIps.Elements()) > maxScopeItems {
			diags.AddAttributeError(path.Root("scope").AtName("private_ips"), "Too many scope entries",
				fmt.Sprintf("scope.private_ips.private_ips holds %d entries. The API accepts at most %d.",
					len(p.PrivateIps.Elements()), maxScopeItems))
		}

		// IPv4 only, a prefix within /8../32, private addresses only, no repeats.
		if !p.PrivateIps.IsUnknown() {
			seen := map[string]bool{}
			for _, e := range p.PrivateIps.Elements() {
				valuable, ok := e.(basetypes.StringValuable)
				if !ok {
					continue
				}
				v, d := valuable.ToStringValue(ctx)
				diags.Append(d...)
				if v.IsNull() || v.IsUnknown() {
					continue
				}
				raw := v.ValueString()

				// A bare address is treated as /32, as the API does.
				var addr netip.Addr
				bits := 32
				if strings.Contains(raw, "/") {
					prefix, err := netip.ParsePrefix(raw)
					if err != nil {
						diags.AddAttributeError(path.Root("scope").AtName("private_ips"), "Invalid IP address",
							"scope.private_ips lists "+strconv.Quote(raw)+": it is not a valid IPv4 CIDR.")
						continue
					}
					addr, bits = prefix.Addr(), prefix.Bits()
				} else {
					parsed, err := netip.ParseAddr(raw)
					if err != nil {
						diags.AddAttributeError(path.Root("scope").AtName("private_ips"), "Invalid IP address",
							"scope.private_ips lists "+strconv.Quote(raw)+": it is not a valid IPv4 address.")
						continue
					}
					addr = parsed
				}
				if !addr.Is4() {
					diags.AddAttributeError(path.Root("scope").AtName("private_ips"), "Invalid IP address",
						"scope.private_ips lists "+strconv.Quote(raw)+": only IPv4 is supported.")
					continue
				}
				if bits < 8 || bits > 32 {
					diags.AddAttributeError(path.Root("scope").AtName("private_ips"), "Invalid IP address",
						"scope.private_ips lists "+strconv.Quote(raw)+": "+
							fmt.Sprintf("a prefix length of /%d is outside /8../32.", bits))
					continue
				}
				if !addr.IsPrivate() {
					diags.AddAttributeError(path.Root("scope").AtName("private_ips"), "Invalid IP address",
						"scope.private_ips lists "+strconv.Quote(raw)+": it is a public address; put it in public_ips.")
					continue
				}
				// Keyed on addr/bits like the API; a bare address and its /32 are one entry.
				key := netip.PrefixFrom(addr, bits).String()
				if seen[key] {
					diags.AddAttributeError(path.Root("scope").AtName("private_ips"), "Invalid IP address",
						"scope.private_ips lists "+strconv.Quote(raw)+": it is listed more than once.")
					continue
				}
				seen[key] = true
			}
		}
	}

	// --- public_ips ---
	if !publicIps.IsNull() && !publicIps.IsUnknown() {
		var p publicIpsPlan
		diags.Append(publicIps.As(ctx, &p, basetypes.ObjectAsOptions{})...)

		if p.IsAny.ValueBool() && !p.PublicIps.IsNull() && !p.PublicIps.IsUnknown() && len(p.PublicIps.Elements()) > 0 {
			diags.AddAttributeError(path.Root("scope").AtName("public_ips"), "Conflicting scope dimension",
				"scope.public_ips sets is_any = true and also lists public_ips. A dimension is either "+
					"every entity or the ones named, not both.\n\nRemove is_any to scope to the listed ids, "+
					"or remove public_ips to apply to all.")
		}
		if !p.IsAny.IsNull() && !p.IsAny.IsUnknown() && !p.IsAny.ValueBool() &&
			!p.PublicIps.IsUnknown() && len(p.PublicIps.Elements()) == 0 {
			diags.AddAttributeError(path.Root("scope").AtName("public_ips"), "Empty scope dimension",
				"scope.public_ips sets is_any = false but names no public IP, so it would match "+
					"nothing.\n\nName at least one, or set is_any = true to apply to all.")
		}
		if !p.PublicIps.IsUnknown() && len(p.PublicIps.Elements()) > maxScopeItems {
			diags.AddAttributeError(path.Root("scope").AtName("public_ips"), "Too many scope entries",
				fmt.Sprintf("scope.public_ips.public_ips holds %d entries. The API accepts at most %d.",
					len(p.PublicIps.Elements()), maxScopeItems))
		}

		// IPv4 only, a prefix within /8../32, public addresses only, no repeats.
		if !p.PublicIps.IsUnknown() {
			seen := map[string]bool{}
			for _, e := range p.PublicIps.Elements() {
				valuable, ok := e.(basetypes.StringValuable)
				if !ok {
					continue
				}
				v, d := valuable.ToStringValue(ctx)
				diags.Append(d...)
				if v.IsNull() || v.IsUnknown() {
					continue
				}
				raw := v.ValueString()

				// A bare address is treated as /32, as the API does.
				var addr netip.Addr
				bits := 32
				if strings.Contains(raw, "/") {
					prefix, err := netip.ParsePrefix(raw)
					if err != nil {
						diags.AddAttributeError(path.Root("scope").AtName("public_ips"), "Invalid IP address",
							"scope.public_ips lists "+strconv.Quote(raw)+": it is not a valid IPv4 CIDR.")
						continue
					}
					addr, bits = prefix.Addr(), prefix.Bits()
				} else {
					parsed, err := netip.ParseAddr(raw)
					if err != nil {
						diags.AddAttributeError(path.Root("scope").AtName("public_ips"), "Invalid IP address",
							"scope.public_ips lists "+strconv.Quote(raw)+": it is not a valid IPv4 address.")
						continue
					}
					addr = parsed
				}
				if !addr.Is4() {
					diags.AddAttributeError(path.Root("scope").AtName("public_ips"), "Invalid IP address",
						"scope.public_ips lists "+strconv.Quote(raw)+": only IPv4 is supported.")
					continue
				}
				if bits < 8 || bits > 32 {
					diags.AddAttributeError(path.Root("scope").AtName("public_ips"), "Invalid IP address",
						"scope.public_ips lists "+strconv.Quote(raw)+": "+
							fmt.Sprintf("a prefix length of /%d is outside /8../32.", bits))
					continue
				}
				if addr.IsPrivate() {
					diags.AddAttributeError(path.Root("scope").AtName("public_ips"), "Invalid IP address",
						"scope.public_ips lists "+strconv.Quote(raw)+": it is a private address; put it in private_ips.")
					continue
				}
				// Keyed on addr/bits like the API; a bare address and its /32 are one entry.
				key := netip.PrefixFrom(addr, bits).String()
				if seen[key] {
					diags.AddAttributeError(path.Root("scope").AtName("public_ips"), "Invalid IP address",
						"scope.public_ips lists "+strconv.Quote(raw)+": it is listed more than once.")
					continue
				}
				seen[key] = true
			}
		}
	}

	// --- users ---
	if !users.IsNull() && !users.IsUnknown() {
		var p usersPlan
		diags.Append(users.As(ctx, &p, basetypes.ObjectAsOptions{})...)

		if p.IsAny.ValueBool() && !p.Users.IsNull() && !p.Users.IsUnknown() && len(p.Users.Elements()) > 0 {
			diags.AddAttributeError(path.Root("scope").AtName("users"), "Conflicting scope dimension",
				"scope.users sets is_any = true and also lists users. A dimension is either "+
					"every entity or the ones named, not both.\n\nRemove is_any to scope to the listed ids, "+
					"or remove users to apply to all.")
		}
		if p.IsAny.ValueBool() && !p.UserGroups.IsNull() && !p.UserGroups.IsUnknown() && len(p.UserGroups.Elements()) > 0 {
			diags.AddAttributeError(path.Root("scope").AtName("users"), "Conflicting scope dimension",
				"scope.users sets is_any = true and also lists user_groups. A dimension is either "+
					"every entity or the ones named, not both.\n\nRemove is_any to scope to the listed ids, "+
					"or remove user_groups to apply to all.")
		}
		if !p.IsAny.IsNull() && !p.IsAny.IsUnknown() && !p.IsAny.ValueBool() &&
			!p.Users.IsUnknown() && len(p.Users.Elements()) == 0 &&
			!p.UserGroups.IsUnknown() && len(p.UserGroups.Elements()) == 0 {
			diags.AddAttributeError(path.Root("scope").AtName("users"), "Empty scope dimension",
				"scope.users sets is_any = false but names no user or user group, so it would match "+
					"nothing.\n\nName at least one, or set is_any = true to apply to all.")
		}
		if !p.Users.IsUnknown() && len(p.Users.Elements()) > maxScopeItems {
			diags.AddAttributeError(path.Root("scope").AtName("users"), "Too many scope entries",
				fmt.Sprintf("scope.users.users holds %d entries. The API accepts at most %d.",
					len(p.Users.Elements()), maxScopeItems))
		}
		if !p.UserGroups.IsUnknown() && len(p.UserGroups.Elements()) > maxScopeItems {
			diags.AddAttributeError(path.Root("scope").AtName("users"), "Too many scope entries",
				fmt.Sprintf("scope.users.user_groups holds %d entries. The API accepts at most %d.",
					len(p.UserGroups.Elements()), maxScopeItems))
		}
	}
}
