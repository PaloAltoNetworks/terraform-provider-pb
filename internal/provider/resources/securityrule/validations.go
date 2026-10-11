// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// Runs offline, before Configure, so nothing here may call the API.
//
// No ConfigValidators: resourcevalidator is presence-only and reports whenever
// every listed path is null, with no concept of an absent parent. Every control
// is an Optional parent, so none of it is safe here.

// ValidateConfig reads the configuration only and never alters the plan.
func (r *Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config gen.SecurityRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// scope and controls are independent: a bad scope says nothing about
	// whether the controls are valid, so both stages report in one plan.
	//
	// convert tests only the diagnostics of the conversion it just performed.
	// Testing resp.Diagnostics instead would let a scope error cancel all 26
	// control checks.
	convert := func(v basetypes.ObjectValuable) (basetypes.ObjectValue, bool) {
		obj, d := v.ToObjectValue(ctx)
		resp.Diagnostics.Append(d...)
		return obj, !d.HasError()
	}

	if scope, ok := convert(config.Scope); ok {
		shared.ValidateScope(ctx, scope, &resp.Diagnostics)
	}

	if controls, ok := convert(config.Controls); ok {
		validateControls(ctx, controls, &resp.Diagnostics)
	}
}

func validateControls(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controls.IsNull() || controls.IsUnknown() {
		return
	}

	validateAllowedPrinters(ctx, controls, diags)
	validateAllowedOrBlockedExtensions(ctx, controls, diags)
	validateAuthenticationFactor(ctx, controls, diags)
	validateConcurrentNumberOfDevices(ctx, controls, diags)
	validateDNSOverHTTPS(ctx, controls, diags)
	validateFlushBrowserData(ctx, controls, diags)
	validateLegacyPasswordManager(ctx, controls, diags)
	validateDomainLists(ctx, controls, diags)
	validateSimpleControls(ctx, controls, diags)
	validateBrowserSelfProtection(ctx, controls, diags)
}

// --- controls with their own shape ----------------------------------------

func validateAllowedPrinters(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "allowed_printers")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	printers, listKnown := listLength(c["allowed_printers"])
	switch {
	case action == "allowSpecific" && listKnown && printers == 0:
		diags.AddAttributeError(at.AtName("allowed_printers"), "Missing printers",
			"allowed_printers sets action = \"allowSpecific\" but names no printers, so it "+
				"would allow none.")
	case action == "allowAny" && listKnown && printers > 0:
		diags.AddAttributeError(at.AtName("allowed_printers"), "Unused printers",
			"allowed_printers names printers while action = \"allowAny\", which allows every "+
				"printer.")
	}

	// The API accepts this under allowAny and silently discards it, then returns
	// nothing — so the apply fails its consistency check rather than erroring.
	if action == "allowAny" && isSet(c["allow_save_as_pdf"]) {
		diags.AddAttributeError(at.AtName("allow_save_as_pdf"), "Unused print option",
			"allowed_printers.allow_save_as_pdf applies only when action = \"allowSpecific\". "+
				"Under \"allowAny\" the API discards it and returns nothing, which fails the apply.")
	}
}

func validateAllowedOrBlockedExtensions(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "allowed_or_blocked_extensions")
	if !ok {
		return
	}
	mode, known := knownString(c["mode"])
	if !known {
		return
	}

	extensions, listKnown := listLength(c["extensions"])
	byList := mode == "allowByList" || mode == "blockByListOrRisk"

	switch {
	case mode == "allowByList" && listKnown && extensions == 0:
		diags.AddAttributeError(at.AtName("extensions"), "Missing extensions",
			"allowed_or_blocked_extensions sets mode = \"allowByList\" but names none.")
	case mode == "blockByListOrRisk" && listKnown && extensions == 0 && isAbsent(c["risk_level"]):
		diags.AddAttributeError(at, "Nothing to block",
			"allowed_or_blocked_extensions sets mode = \"blockByListOrRisk\" but names neither "+
				"extensions nor a risk_level.")
	case !byList && listKnown && extensions > 0:
		diags.AddAttributeError(at.AtName("extensions"), "Unused extensions",
			"allowed_or_blocked_extensions names extensions while mode = "+strconv.Quote(mode)+
				", which applies to every extension.")
	}

	if mode != "blockByListOrRisk" && isSet(c["risk_level"]) {
		diags.AddAttributeError(at.AtName("risk_level"), "Unused risk level",
			"allowed_or_blocked_extensions.risk_level applies only when mode = "+
				"\"blockByListOrRisk\"; it is "+strconv.Quote(mode)+".")
	}
}

func validateAuthenticationFactor(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "authentication_factor")
	if !ok {
		return
	}
	method, known := knownString(c["method"])
	if !known {
		return
	}

	// pin_code.min_length and max_failed_attempts look required under
	// method = "pinCode", but both carry a schema Default, so neither is ever
	// null here and the API fills them regardless. Nothing to check.

	if idp, idpOK := nestedAttrs(ctx, c["identity_provider"], diags); idpOK {
		if source, known := knownString(idp["profile_source"]); known {
			switch {
			case source == "custom" && isNullFor(idp["auth_profile_id"]):
				diags.AddAttributeError(at.AtName("identity_provider").AtName("auth_profile_id"),
					"Missing auth profile",
					"authentication_factor.identity_provider.auth_profile_id is required when "+
						"profile_source = \"custom\".")
			case source != "custom" && isSet(idp["auth_profile_id"]):
				diags.AddAttributeError(at.AtName("identity_provider").AtName("auth_profile_id"),
					"Unused auth profile",
					"authentication_factor.identity_provider.auth_profile_id applies only when "+
						"profile_source = \"custom\"; it is "+strconv.Quote(source)+".")
			}
		}
	}

	if passkey, passkeyOK := nestedAttrs(ctx, c["passkey"], diags); passkeyOK && method == "passkey" {
		external, internal := passkey["external_authenticator"], passkey["internal_authenticator"]
		if isFalse(external) && isFalse(internal) && !external.IsUnknown() && !internal.IsUnknown() {
			diags.AddAttributeError(at.AtName("passkey"), "No authenticator selected",
				"authentication_factor.passkey turns off both external_authenticator and "+
					"internal_authenticator, leaving nothing to authenticate with.")
		}
	}
}

func validateConcurrentNumberOfDevices(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "concurrent_number_of_devices")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	limits := []string{"limit_mode", "max_total_devices", "max_desktop_devices", "max_mobile_devices"}
	if action == "unlimited" {
		for _, name := range limits {
			if isSet(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused device limit",
					"concurrent_number_of_devices."+name+" has no effect while action = \"unlimited\".")
			}
		}
		return
	}

	if isNullFor(c["limit_mode"]) {
		diags.AddAttributeError(at.AtName("limit_mode"), "Missing limit mode",
			"concurrent_number_of_devices sets action = \"limited\" but no limit_mode, so it "+
				"does not say what to count.")
	}

	mode, modeKnown := knownString(c["limit_mode"])
	if !modeKnown {
		return
	}
	switch mode {
	case "byTotalDevices":
		if isNullFor(c["max_total_devices"]) {
			diags.AddAttributeError(at.AtName("max_total_devices"), "Missing device limit",
				"concurrent_number_of_devices.max_total_devices is required when "+
					"limit_mode = \"byTotalDevices\".")
		}
		for _, name := range []string{"max_desktop_devices", "max_mobile_devices"} {
			if isSet(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused device limit",
					"concurrent_number_of_devices."+name+" applies only when "+
						"limit_mode = \"byDeviceType\".")
			}
		}
	case "byDeviceType":
		for _, name := range []string{"max_desktop_devices", "max_mobile_devices"} {
			if isNullFor(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Missing device limit",
					"concurrent_number_of_devices."+name+" is required when "+
						"limit_mode = \"byDeviceType\".")
			}
		}
		if isSet(c["max_total_devices"]) {
			diags.AddAttributeError(at.AtName("max_total_devices"), "Unused device limit",
				"concurrent_number_of_devices.max_total_devices applies only when "+
					"limit_mode = \"byTotalDevices\".")
		}
	}
}

func validateDNSOverHTTPS(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "dns_over_https")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	if action == "enable" && isNullFor(c["failure_mode"]) {
		diags.AddAttributeError(at.AtName("failure_mode"), "Missing failure mode",
			"dns_over_https sets action = \"enable\" but no failure_mode, so it does not say "+
				"what to do when resolution fails.")
		return
	}
	if action != "enable" {
		for _, name := range []string{"failure_mode", "resolver_url"} {
			if isSet(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused DNS setting",
					"dns_over_https."+name+" has no effect while action = \"disable\".")
			}
		}
	}
}

func validateFlushBrowserData(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "flush_browser_data")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	if action != "enable" {
		for _, name := range []string{"trigger", "data_types", "interval_hours"} {
			if isSet(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused flush setting",
					"flush_browser_data."+name+" has no effect while action = \"disable\".")
			}
		}
		return
	}

	if isNullFor(c["trigger"]) {
		diags.AddAttributeError(at.AtName("trigger"), "Missing trigger",
			"flush_browser_data is enabled but sets no trigger, so it does not say when to flush.")
	}
	// An empty data_types is already rejected by the schema's SizeBetween(1, 8).

	trigger, triggerKnown := knownString(c["trigger"])
	if !triggerKnown {
		return
	}
	switch {
	case trigger == "timePeriod" && isNullFor(c["interval_hours"]):
		diags.AddAttributeError(at.AtName("interval_hours"), "Missing interval",
			"flush_browser_data.interval_hours is required when trigger = \"timePeriod\".")
	case trigger != "timePeriod" && isSet(c["interval_hours"]):
		diags.AddAttributeError(at.AtName("interval_hours"), "Unused interval",
			"flush_browser_data.interval_hours applies only when trigger = \"timePeriod\"; it "+
				"is "+strconv.Quote(trigger)+".")
	}
}

func validateLegacyPasswordManager(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "legacy_password_manager")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	if action == "disable" {
		for _, name := range []string{"mfa_required", "mfa_prompt_frequency_minutes"} {
			if isSet(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused password manager setting",
					"legacy_password_manager."+name+" has no effect while action = \"disable\".")
			}
		}
		return
	}

	// disable_password_export is the mirror image: the API rejects it on enable.
	if isSet(c["disable_password_export"]) {
		diags.AddAttributeError(at.AtName("disable_password_export"), "Unused export setting",
			"legacy_password_manager.disable_password_export applies only when "+
				"action = \"disable\".")
	}
	if isSet(c["mfa_prompt_frequency_minutes"]) && isFalse(c["mfa_required"]) &&
		!c["mfa_required"].IsUnknown() {
		diags.AddAttributeError(at.AtName("mfa_prompt_frequency_minutes"), "Unused MFA interval",
			"legacy_password_manager.mfa_prompt_frequency_minutes sets how often to re-prompt, "+
				"so it needs mfa_required = true.")
	}
}

// --- controls that gate one list on one action -----------------------------

// domainListControls each require a list under one action and forbid it under
// the others. Same rule, different names, so they are driven from a table
// rather than written out nine times.
var domainListControls = []struct {
	control, list, requiredWhen string
}{
	{"authentication_server_allowlist", "included_domains", "allowList"},
	{"kerberos_delegation_allowlist", "included_domains", "allow"},
	{"restrict_extension_host_permissions", "included_domains", "enableForSpecificDomains"},
	{"block_extensions_by_permissions", "blocked_permissions", "blockByPermission"},
	{"open_links_in_external_apps", "allowed_apps", "allowSpecificApps"},
}

func validateDomainLists(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	for _, rule := range domainListControls {
		c, at, ok := controlAttrs(ctx, controls, rule.control)
		if !ok {
			continue
		}
		action, known := knownString(c["action"])
		if !known {
			continue
		}
		n, listKnown := listLength(c[rule.list])
		if !listKnown {
			continue
		}
		switch {
		case action == rule.requiredWhen && n == 0:
			diags.AddAttributeError(at.AtName(rule.list), "Missing "+rule.list,
				rule.control+" sets action = "+strconv.Quote(action)+" but names nothing in "+
					rule.list+".")
		case action != rule.requiredWhen && n > 0:
			diags.AddAttributeError(at.AtName(rule.list), "Unused "+rule.list,
				rule.control+"."+rule.list+" applies only when action = "+
					strconv.Quote(rule.requiredWhen)+"; it is "+strconv.Quote(action)+".")
		}
	}
}

// --- controls whose off action takes no settings ---------------------------

var offActionControls = []struct {
	control, off string
	fields       []string
}{
	{"browser_lock", "disable", []string{"idle_timeout_minutes"}},
	{"session_refresh", "disable", []string{"max_session_duration", "on_browser_closed"}},
	{"browser_self_protection", "disable", []string{"enforcement"}},
}

func validateSimpleControls(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	for _, rule := range offActionControls {
		c, at, ok := controlAttrs(ctx, controls, rule.control)
		if !ok {
			continue
		}
		action, known := knownString(c["action"])
		if !known || action != rule.off {
			continue
		}
		for _, name := range rule.fields {
			if isSet(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused control setting",
					rule.control+"."+name+" has no effect while action = "+
						strconv.Quote(rule.off)+".")
			}
		}
	}
}

// The only off-action control that also requires a field when switched on.
func validateBrowserSelfProtection(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "browser_self_protection")
	if !ok {
		return
	}
	if action, known := knownString(c["action"]); known && action == "enable" &&
		isNullFor(c["enforcement"]) {
		diags.AddAttributeError(at.AtName("enforcement"), "Missing enforcement",
			"browser_self_protection is enabled but sets no enforcement, so it does not say "+
				"what to do.")
	}
}

// --- helpers ---------------------------------------------------------------
//
// Unknown is never a violation: it may yet resolve to a compliant value.

// control returns one control's attributes and its path, or false when the
// practitioner did not configure it.
func controlAttrs(ctx context.Context, controls basetypes.ObjectValue, name string) (map[string]attr.Value, path.Path, bool) {
	at := path.Root("controls").AtName(name)
	v, ok := controls.Attributes()[name]
	if !ok {
		return nil, at, false
	}
	o, ok := v.(basetypes.ObjectValuable)
	if !ok || v.IsNull() || v.IsUnknown() {
		return nil, at, false
	}
	obj, d := o.ToObjectValue(ctx)
	if d.HasError() {
		return nil, at, false
	}
	return obj.Attributes(), at, true
}

// nested reads a sub-object of a control.
func nestedAttrs(ctx context.Context, v attr.Value, diags *diag.Diagnostics) (map[string]attr.Value, bool) {
	o, ok := v.(basetypes.ObjectValuable)
	if !ok || v == nil || v.IsNull() || v.IsUnknown() {
		return nil, false
	}
	obj, d := o.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return nil, false
	}
	return obj.Attributes(), true
}

// For rules that fire on presence: an unknown counts as absent.
func isAbsent(v attr.Value) bool { return v == nil || v.IsNull() || v.IsUnknown() }

// Definitely there.
func isSet(v attr.Value) bool { return v != nil && !v.IsNull() && !v.IsUnknown() }

// Definitely not there. Not the negation of isSet: an unknown is neither.
func isNullFor(v attr.Value) bool { return v == nil || v.IsNull() }

func knownString(v attr.Value) (string, bool) {
	s, ok := v.(basetypes.StringValue)
	if !ok || s.IsNull() || s.IsUnknown() {
		return "", false
	}
	return s.ValueString(), true
}

// False or left out. Unknown is neither, so a rule reading it stays quiet.
func isFalse(v attr.Value) bool {
	b, ok := v.(basetypes.BoolValue)
	if !ok {
		return false
	}
	return b.IsNull() || (!b.IsUnknown() && !b.ValueBool())
}

// Counts entries whatever they hold; false when the list is not yet known.
func listLength(v attr.Value) (int, bool) {
	l, ok := v.(basetypes.ListValue)
	if !ok || l.IsUnknown() {
		return 0, false
	}
	return len(l.Elements()), true
}
