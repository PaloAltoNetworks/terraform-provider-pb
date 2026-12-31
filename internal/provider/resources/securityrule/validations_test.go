// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_security_rule"
)

func nullOf(t *testing.T, typ attr.Type) attr.Value {
	t.Helper()
	v, err := typ.ValueFromTerraform(context.Background(),
		tftypes.NewValue(typ.TerraformType(context.Background()), nil))
	if err != nil {
		t.Fatalf("null %T: %s", typ, err)
	}
	return v
}

func unknownOf(t *testing.T, typ attr.Type) attr.Value {
	t.Helper()
	v, err := typ.ValueFromTerraform(context.Background(),
		tftypes.NewValue(typ.TerraformType(context.Background()), tftypes.UnknownValue))
	if err != nil {
		t.Fatalf("unknown %T: %s", typ, err)
	}
	return v
}

func objectWith(t *testing.T, attrTypes map[string]attr.Type, set map[string]attr.Value) basetypes.ObjectValue {
	t.Helper()
	attrs := make(map[string]attr.Value, len(attrTypes))
	for n, ty := range attrTypes {
		attrs[n] = nullOf(t, ty)
	}
	for n, v := range set {
		if _, ok := attrTypes[n]; !ok {
			t.Fatalf("%s is not an attribute here", n)
		}
		attrs[n] = v
	}
	return types.ObjectValueMust(attrTypes, attrs)
}

// oneControl builds a controls object holding one configured control.
func oneControl(t *testing.T, name string, set map[string]attr.Value) basetypes.ObjectValue {
	t.Helper()
	ctx := context.Background()
	ctlTypes := gen.ControlsValue{}.AttributeTypes(ctx)
	typ, ok := ctlTypes[name].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("controls.%s is not an object", name)
	}
	return objectWith(t, ctlTypes, map[string]attr.Value{name: objectWith(t, typ.AttrTypes, set)})
}

// sub builds one of authentication_factor's sub-objects — the only control
// with any.
func sub(t *testing.T, name string, set map[string]attr.Value) attr.Value {
	t.Helper()
	ctx := context.Background()
	ctlType, ok := gen.ControlsValue{}.AttributeTypes(ctx)["authentication_factor"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("controls.authentication_factor is not an object")
	}
	typ, ok := ctlType.AttrTypes[name].(basetypes.ObjectType)
	if !ok {
		t.Fatalf("controls.authentication_factor.%s is not an object", name)
	}
	return objectWith(t, typ.AttrTypes, set)
}

func strList(values ...string) basetypes.ListValue {
	out := make([]attr.Value, 0, len(values))
	for _, v := range values {
		out = append(out, types.StringValue(v))
	}
	return types.ListValueMust(types.StringType, out)
}

func errs(t *testing.T, controls basetypes.ObjectValue) int {
	t.Helper()
	var diags diag.Diagnostics
	validateControls(context.Background(), controls, &diags)
	return len(diags.Errors())
}

func TestValidateControlsIgnoresAbsentAndUnknown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ctlTypes := gen.ControlsValue{}.AttributeTypes(ctx)

	for name, controls := range map[string]basetypes.ObjectValue{
		"no controls block": types.ObjectNull(ctlTypes),
		"not yet known":     types.ObjectUnknown(ctlTypes),
		"all controls null": objectWith(t, ctlTypes, nil),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, controls); got != 0 {
				t.Errorf("errors = %d, want 0", got)
			}
		})
	}
}

func TestValidateAllowedPrinters(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"allowSpecific with printers": {map[string]attr.Value{
			"action": types.StringValue("allowSpecific"), "allowed_printers": strList("HP"),
		}, 0},
		"allowSpecific without printers": {map[string]attr.Value{
			"action": types.StringValue("allowSpecific"), "allowed_printers": strList(),
		}, 1},
		"allowAny with printers": {map[string]attr.Value{
			"action": types.StringValue("allowAny"), "allowed_printers": strList("HP"),
		}, 1},
		"allowAny alone": {map[string]attr.Value{
			"action": types.StringValue("allowAny"),
		}, 0},
		// The API accepts this, discards it, returns nothing, and the apply fails.
		"allowAny with allow_save_as_pdf": {map[string]attr.Value{
			"action": types.StringValue("allowAny"), "allow_save_as_pdf": types.BoolValue(true),
		}, 1},
		"allowSpecific with allow_save_as_pdf": {map[string]attr.Value{
			"action": types.StringValue("allowSpecific"), "allowed_printers": strList("HP"),
			"allow_save_as_pdf": types.BoolValue(true),
		}, 0},
		"unknown action settles nothing": {map[string]attr.Value{
			"action": types.StringUnknown(), "allowed_printers": strList("HP"),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, "allowed_printers", tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateConcurrentNumberOfDevices(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"byTotalDevices": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byTotalDevices"),
			"max_total_devices": types.Int64Value(3),
		}, 0},
		"byTotalDevices without a total": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byTotalDevices"),
		}, 1},
		"byTotalDevices with per-type limits": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byTotalDevices"),
			"max_total_devices": types.Int64Value(3), "max_desktop_devices": types.Int64Value(2),
		}, 1},
		"byDeviceType": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
			"max_desktop_devices": types.Int64Value(2), "max_mobile_devices": types.Int64Value(1),
		}, 0},
		"byDeviceType with unlimited mobiles": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
			"max_desktop_devices": types.Int64Value(2),
		}, 0},
		"byDeviceType with neither limit": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
		}, 1},
		"limited without a mode": {map[string]attr.Value{
			"action": types.StringValue("limited"),
		}, 1},
		"unlimited with limits": {map[string]attr.Value{
			"action": types.StringValue("unlimited"), "max_total_devices": types.Int64Value(3),
		}, 1},
		"unlimited alone": {map[string]attr.Value{
			"action": types.StringValue("unlimited"),
		}, 0},
		"unlimited with a limit mode": {map[string]attr.Value{
			"action": types.StringValue("unlimited"), "limit_mode": types.StringValue("byTotalDevices"),
		}, 1},
		"unlimited with a desktop limit": {map[string]attr.Value{
			"action": types.StringValue("unlimited"), "max_desktop_devices": types.Int64Value(2),
		}, 1},
		"unlimited with a mobile limit": {map[string]attr.Value{
			"action": types.StringValue("unlimited"), "max_mobile_devices": types.Int64Value(1),
		}, 1},
		"byTotalDevices with a mobile limit": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byTotalDevices"),
			"max_total_devices": types.Int64Value(3), "max_mobile_devices": types.Int64Value(1),
		}, 1},
		"byDeviceType with unlimited desktops": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
			"max_mobile_devices": types.Int64Value(1),
		}, 0},
		"byDeviceType with a total": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
			"max_desktop_devices": types.Int64Value(2), "max_mobile_devices": types.Int64Value(1),
			"max_total_devices": types.Int64Value(3),
		}, 1},
		// Unknown is not null: the limit may still be set at apply, so these must not fail plan.
		"byDeviceType with an unknown desktop limit and unlimited mobiles": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
			"max_desktop_devices": types.Int64Unknown(),
		}, 0},
		"byDeviceType with both limits unknown": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
			"max_desktop_devices": types.Int64Unknown(), "max_mobile_devices": types.Int64Unknown(),
		}, 0},
		"byDeviceType blocking both device types": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
			"max_desktop_devices": types.Int64Value(0), "max_mobile_devices": types.Int64Value(0),
		}, 1},
		"byDeviceType blocking desktops only": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
			"max_desktop_devices": types.Int64Value(0), "max_mobile_devices": types.Int64Value(1),
		}, 0},
		"byDeviceType blocking desktops with an unknown mobile limit": {map[string]attr.Value{
			"action": types.StringValue("limited"), "limit_mode": types.StringValue("byDeviceType"),
			"max_desktop_devices": types.Int64Value(0), "max_mobile_devices": types.Int64Unknown(),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, "concurrent_number_of_devices", tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateFlushBrowserData(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"browserClose": {map[string]attr.Value{
			"action": types.StringValue("enable"), "trigger": types.StringValue("browserClose"),
			"data_types": strList("browsingHistory"),
		}, 0},
		"timePeriod with an interval": {map[string]attr.Value{
			"action": types.StringValue("enable"), "trigger": types.StringValue("timePeriod"),
			"data_types": strList("browsingHistory"), "interval_hours": types.Int64Value(24),
		}, 0},
		"timePeriod without an interval": {map[string]attr.Value{
			"action": types.StringValue("enable"), "trigger": types.StringValue("timePeriod"),
			"data_types": strList("browsingHistory"),
		}, 1},
		"browserClose with an interval": {map[string]attr.Value{
			"action": types.StringValue("enable"), "trigger": types.StringValue("browserClose"),
			"data_types": strList("browsingHistory"), "interval_hours": types.Int64Value(24),
		}, 1},
		"enabled without a trigger": {map[string]attr.Value{
			"action": types.StringValue("enable"), "data_types": strList("browsingHistory"),
		}, 1},
		"disabled alone": {map[string]attr.Value{
			"action": types.StringValue("disable"),
		}, 0},
		"disabled with data types": {map[string]attr.Value{
			"action": types.StringValue("disable"), "data_types": strList("browsingHistory"),
		}, 1},
		"disabled with an interval": {map[string]attr.Value{
			"action": types.StringValue("disable"), "interval_hours": types.Int64Value(24),
		}, 1},
		// An empty data_types is the schema's SizeBetween(1, 8) to reject,
		// not ours.
		"enabled without data types": {map[string]attr.Value{
			"action": types.StringValue("enable"), "trigger": types.StringValue("browserClose"),
			"data_types": strList(),
		}, 0},
		"disabled with settings": {map[string]attr.Value{
			"action": types.StringValue("disable"), "trigger": types.StringValue("browserClose"),
		}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, "flush_browser_data", tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateAuthenticationFactor(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"pinCode complete": {map[string]attr.Value{
			"method": types.StringValue("pinCode"),
			"pin_code": sub(t, "pin_code", map[string]attr.Value{
				"min_length": types.Int64Value(6), "max_failed_attempts": types.Int64Value(5),
			}),
		}, 0},
		// min_length and max_failed_attempts both carry a schema Default, so
		// they are never null and the API fills them anyway.
		"pinCode missing both": {map[string]attr.Value{
			"method":   types.StringValue("pinCode"),
			"pin_code": sub(t, "pin_code", nil),
		}, 0},
		// profile_source defaults to useConfiguredAuthProfile, server-side as
		// well as in the schema.
		"identityProvider without a source": {map[string]attr.Value{
			"method":            types.StringValue("identityProvider"),
			"identity_provider": sub(t, "identity_provider", nil),
		}, 0},
		"custom source needs a profile": {map[string]attr.Value{
			"method": types.StringValue("identityProvider"),
			"identity_provider": sub(t, "identity_provider", map[string]attr.Value{
				"profile_source": types.StringValue("custom"),
			}),
		}, 1},
		"profile without a custom source": {map[string]attr.Value{
			"method": types.StringValue("identityProvider"),
			"identity_provider": sub(t, "identity_provider", map[string]attr.Value{
				"profile_source":  types.StringValue("useConfiguredAuthProfile"),
				"auth_profile_id": types.StringValue("x"),
			}),
		}, 1},
		"no passkey authenticator": {map[string]attr.Value{
			"method": types.StringValue("passkey"),
			"passkey": sub(t, "passkey", map[string]attr.Value{
				"external_authenticator": types.BoolValue(false),
				"internal_authenticator": types.BoolValue(false),
			}),
		}, 1},
		"one passkey authenticator": {map[string]attr.Value{
			"method": types.StringValue("passkey"),
			"passkey": sub(t, "passkey", map[string]attr.Value{
				"external_authenticator": types.BoolValue(true),
				"internal_authenticator": types.BoolValue(false),
			}),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, "authentication_factor", tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

// extList builds n extension entries. Only the count matters to the rules, so
// the entries are left null.
func extList(t *testing.T, n int) basetypes.ListValue {
	t.Helper()
	ctx := context.Background()
	ctl, ok := gen.ControlsValue{}.AttributeTypes(ctx)["allowed_or_blocked_extensions"].(basetypes.ObjectType)
	if !ok {
		t.Fatal("controls.allowed_or_blocked_extensions is not an object")
	}
	list, ok := ctl.AttrTypes["extensions"].(basetypes.ListType)
	if !ok {
		t.Fatal("controls.allowed_or_blocked_extensions.extensions is not a list")
	}
	out := make([]attr.Value, 0, n)
	for range n {
		out = append(out, list.ElemType.ValueType(ctx))
	}
	return types.ListValueMust(list.ElemType, out)
}

func TestValidateAllowedOrBlockedExtensions(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"allowByList with extensions": {map[string]attr.Value{
			"mode": types.StringValue("allowByList"), "extensions": extList(t, 1),
		}, 0},
		"allowByList with none": {map[string]attr.Value{
			"mode": types.StringValue("allowByList"), "extensions": extList(t, 0),
		}, 1},
		"blockByListOrRisk with neither": {map[string]attr.Value{
			"mode": types.StringValue("blockByListOrRisk"), "extensions": extList(t, 0),
		}, 1},
		"blockByListOrRisk with a risk level only": {map[string]attr.Value{
			"mode": types.StringValue("blockByListOrRisk"), "extensions": extList(t, 0),
			"risk_level": types.StringValue("high"),
		}, 0},
		"allowAll with extensions": {map[string]attr.Value{
			"mode": types.StringValue("allowAll"), "extensions": extList(t, 1),
		}, 1},
		"blockAll with extensions": {map[string]attr.Value{
			"mode": types.StringValue("blockAll"), "extensions": extList(t, 1),
		}, 1},
		"risk level outside blockByListOrRisk": {map[string]attr.Value{
			"mode": types.StringValue("allowByList"), "extensions": extList(t, 1),
			"risk_level": types.StringValue("high"),
		}, 1},
		"unknown mode": {map[string]attr.Value{
			"mode": types.StringUnknown(), "extensions": extList(t, 1),
			"risk_level": types.StringValue("high"),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, "allowed_or_blocked_extensions", tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateDomainListControls(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    int
	}{
		"allowlist with domains": {"authentication_server_allowlist", map[string]attr.Value{
			"action": types.StringValue("allowList"), "included_domains": strList("example.com"),
		}, 0},
		"allowlist without domains": {"authentication_server_allowlist", map[string]attr.Value{
			"action": types.StringValue("allowList"), "included_domains": strList(),
		}, 1},
		"unset with domains": {"authentication_server_allowlist", map[string]attr.Value{
			"action": types.StringValue("unset"), "included_domains": strList("example.com"),
		}, 1},
		"kerberos allow without domains": {"kerberos_delegation_allowlist", map[string]attr.Value{
			"action": types.StringValue("allow"), "included_domains": strList(),
		}, 1},
		"kerberos domains unused": {"kerberos_delegation_allowlist", map[string]attr.Value{
			"action": types.StringValue("block"), "included_domains": strList("example.com"),
		}, 1},
		"host permissions for specific domains without domains": {"restrict_extension_host_permissions", map[string]attr.Value{
			"action": types.StringValue("enableForSpecificDomains"), "included_domains": strList(),
		}, 1},
		"host permissions for specific domains with domains": {"restrict_extension_host_permissions", map[string]attr.Value{
			"action": types.StringValue("enableForSpecificDomains"), "included_domains": strList("example.com"),
		}, 0},
		"host permission domains unused": {"restrict_extension_host_permissions", map[string]attr.Value{
			"action": types.StringValue("disable"), "included_domains": strList("example.com"),
		}, 1},
		"permissions required": {"block_extensions_by_permissions", map[string]attr.Value{
			"action": types.StringValue("blockByPermission"), "blocked_permissions": strList(),
		}, 1},
		"permissions named": {"block_extensions_by_permissions", map[string]attr.Value{
			"action": types.StringValue("blockByPermission"), "blocked_permissions": strList("tabs"),
		}, 0},
		"permissions unused": {"block_extensions_by_permissions", map[string]attr.Value{
			"action": types.StringValue("grantAll"), "blocked_permissions": strList("tabs"),
		}, 1},
		"apps required": {"open_links_in_external_apps", map[string]attr.Value{
			"action": types.StringValue("allowSpecificApps"), "allowed_apps": strList(),
		}, 1},
		"apps unused": {"open_links_in_external_apps", map[string]attr.Value{
			"action": types.StringValue("alwaysAllow"), "allowed_apps": strList("mailto"),
		}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateOffActionControls(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    int
	}{
		"browser_lock disabled with a timeout": {"browser_lock", map[string]attr.Value{
			"action": types.StringValue("disable"), "idle_timeout_minutes": types.Int64Value(15),
		}, 1},
		"browser_lock enabled with a timeout": {"browser_lock", map[string]attr.Value{
			"action": types.StringValue("enable"), "idle_timeout_minutes": types.Int64Value(15),
		}, 0},
		"session_refresh disabled with settings": {"session_refresh", map[string]attr.Value{
			"action": types.StringValue("disable"), "on_browser_closed": types.BoolValue(true),
		}, 1},
		"session_refresh disabled with a max duration": {"session_refresh", map[string]attr.Value{
			"action": types.StringValue("disable"), "max_session_duration": types.StringValue("8h"),
		}, 1},
		"session_refresh disabled with an inactivity timeout": {"session_refresh", map[string]attr.Value{
			"action": types.StringValue("disable"), "inactivity_timeout": types.StringValue("15min"),
		}, 1},
		"session_refresh enabled with an inactivity timeout": {"session_refresh", map[string]attr.Value{
			"action": types.StringValue("enable"), "inactivity_timeout": types.StringValue("15min"),
		}, 0},
		"session_refresh enabled with a max duration": {"session_refresh", map[string]attr.Value{
			"action": types.StringValue("enable"), "max_session_duration": types.StringValue("8h"),
		}, 0},
		"self protection enabled without enforcement": {"browser_self_protection", map[string]attr.Value{
			"action": types.StringValue("enable"),
		}, 1},
		"self protection disabled with enforcement": {"browser_self_protection", map[string]attr.Value{
			"action": types.StringValue("disable"), "enforcement": types.StringValue("block"),
		}, 1},
		"self protection enabled with enforcement": {"browser_self_protection", map[string]attr.Value{
			"action": types.StringValue("enable"), "enforcement": types.StringValue("block"),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateDNSOverHTTPSAndPasswordManager(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    int
	}{
		"dns enabled without a failure mode": {"dns_over_https", map[string]attr.Value{
			"action": types.StringValue("enable"),
		}, 1},
		"dns enabled with one": {"dns_over_https", map[string]attr.Value{
			"action": types.StringValue("enable"), "failure_mode": types.StringValue("blockOnFailure"),
		}, 0},
		"dns disabled with settings": {"dns_over_https", map[string]attr.Value{
			"action": types.StringValue("disable"), "resolver_url": types.StringValue("https://x/dns"),
		}, 1},
		"dns disabled with a failure mode": {"dns_over_https", map[string]attr.Value{
			"action": types.StringValue("disable"), "failure_mode": types.StringValue("blockOnFailure"),
		}, 1},
		"dns disabled alone": {"dns_over_https", map[string]attr.Value{
			"action": types.StringValue("disable"),
		}, 0},
		"password manager disabled with mfa": {"legacy_password_manager", map[string]attr.Value{
			"action": types.StringValue("disable"), "mfa_required": types.BoolValue(true),
		}, 1},
		"password manager disabled with an mfa interval": {"legacy_password_manager", map[string]attr.Value{
			"action": types.StringValue("disable"), "mfa_prompt_frequency_minutes": types.Int64Value(5),
		}, 1},
		"password manager disabled with export blocked": {"legacy_password_manager", map[string]attr.Value{
			"action": types.StringValue("disable"), "disable_password_export": types.BoolValue(true),
		}, 0},
		"export only applies to disable": {"legacy_password_manager", map[string]attr.Value{
			"action": types.StringValue("enable"), "disable_password_export": types.BoolValue(true),
		}, 1},
		"mfa interval needs mfa": {"legacy_password_manager", map[string]attr.Value{
			"action": types.StringValue("enable"), "mfa_required": types.BoolValue(false),
			"mfa_prompt_frequency_minutes": types.Int64Value(5),
		}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

// A configured control whose action is unknown. Every rule keys off the action,
// so without the guard an unknown reads as "" and the "applies only when
// action = X" rules all fire. Distinct from an unknown control, below.
func TestValidateControlsAcceptsUnknownAction(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
	}{
		"domain list": {"authentication_server_allowlist", map[string]attr.Value{
			"action": types.StringUnknown(), "included_domains": strList("example.com"),
		}},
		"permissions": {"block_extensions_by_permissions", map[string]attr.Value{
			"action": types.StringUnknown(), "blocked_permissions": strList("tabs"),
		}},
		"off-action control": {"browser_lock", map[string]attr.Value{
			"action": types.StringUnknown(), "idle_timeout_minutes": types.Int64Value(15),
		}},
		"device limits": {"concurrent_number_of_devices", map[string]attr.Value{
			"action": types.StringUnknown(), "max_total_devices": types.Int64Value(3),
		}},
		"flush settings": {"flush_browser_data", map[string]attr.Value{
			"action": types.StringUnknown(), "trigger": types.StringValue("browserClose"),
		}},
		"printers": {"allowed_printers", map[string]attr.Value{
			"action": types.StringUnknown(), "allow_save_as_pdf": types.BoolValue(true),
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != 0 {
				t.Errorf("errors = %d, want 0: the action may yet resolve", got)
			}
		})
	}
}

// Every rule must stay quiet on an unknown: a config interpolating a control
// from another resource has to plan.
func TestValidateControlsAcceptsUnknownControls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ctlTypes := gen.ControlsValue{}.AttributeTypes(ctx)

	for _, name := range []string{"allowed_printers", "concurrent_number_of_devices",
		"flush_browser_data", "authentication_factor", "dns_over_https"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			controls := objectWith(t, ctlTypes, map[string]attr.Value{
				name: unknownOf(t, ctlTypes[name]),
			})
			if got := errs(t, controls); got != 0 {
				t.Errorf("errors = %d, want 0 for an unknown %s", got, name)
			}
		})
	}
}

// A control object that does not match its generated type must fail loudly.
// Read by key, the renamed action would come back null and every check on
// browser_self_protection would be skipped without a word.
func TestValidateControlsRejectsAMismatchedControl(t *testing.T) {
	ctx := context.Background()
	ctlTypes := gen.ControlsValue{}.AttributeTypes(ctx)

	renamed := types.ObjectValueMust(
		map[string]attr.Type{"actoin": types.StringType, "enforcement": types.StringType},
		map[string]attr.Value{"actoin": types.StringValue("enable"), "enforcement": types.StringNull()},
	)
	attrs := make(map[string]attr.Value, len(ctlTypes))
	for name, typ := range ctlTypes {
		attrs[name] = nullOf(t, typ)
	}
	attrs["browser_self_protection"] = renamed
	attrTypes := make(map[string]attr.Type, len(ctlTypes))
	for name, typ := range ctlTypes {
		attrTypes[name] = typ
	}
	attrTypes["browser_self_protection"] = renamed.Type(ctx)

	var diags diag.Diagnostics
	validateControls(ctx, types.ObjectValueMust(attrTypes, attrs), &diags)
	if !diags.HasError() {
		t.Fatal("expected an error for a control that does not match its generated type, got none")
	}
}
