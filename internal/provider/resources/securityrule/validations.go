// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// Runs offline, before Configure, so nothing here may call the API.
// No ConfigValidators: resourcevalidator reports on every null path and has no
// concept of an absent parent, and every control is an Optional parent.
// An unknown value is never a violation: it may yet resolve to a valid one.

// ValidateConfig reads the configuration only and never alters the plan.
func (r *Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config gen.SecurityRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scope, d := config.Scope.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	shared.ValidateScope(ctx, scope, &resp.Diagnostics)

	controls, d := config.Controls.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateControls(ctx, controls, &resp.Diagnostics)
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
	validateAuthenticationServerAllowlist(ctx, controls, diags)
	validateKerberosDelegationAllowlist(ctx, controls, diags)
	validateRestrictExtensionHostPermissions(ctx, controls, diags)
	validateBlockExtensionsByPermissions(ctx, controls, diags)
	validateOpenLinksInExternalApps(ctx, controls, diags)
	validateBrowserLock(ctx, controls, diags)
	validateSessionRefresh(ctx, controls, diags)
	validateBrowserSelfProtection(ctx, controls, diags)
}

func validateAllowedPrinters(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["allowed_printers"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("allowed_printers")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	allowedPrinters, _ := attrs["allowed_printers"].(basetypes.ListValue)
	allowSaveAsPdf := attrs["allow_save_as_pdf"]

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() == "allowSpecific" && !allowedPrinters.IsUnknown() && len(allowedPrinters.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("allowed_printers"), "Missing printers",
			"allowed_printers sets action = \"allowSpecific\" but names no printers, so it "+
				"would allow none.")
	}
	if action.ValueString() == "allowAny" && !allowedPrinters.IsUnknown() && len(allowedPrinters.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("allowed_printers"), "Unused printers",
			"allowed_printers names printers while action = \"allowAny\", which allows every "+
				"printer.")
	}

	// Under allowAny the API discards this and returns nothing, so even false fails the apply.
	if action.ValueString() == "allowAny" && !allowSaveAsPdf.IsNull() && !allowSaveAsPdf.IsUnknown() {
		diags.AddAttributeError(at.AtName("allow_save_as_pdf"), "Unused print option",
			"allowed_printers.allow_save_as_pdf applies only when action = \"allowSpecific\". "+
				"Under \"allowAny\" the API discards it and returns nothing, which fails the apply.")
	}
}

func validateAllowedOrBlockedExtensions(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["allowed_or_blocked_extensions"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("allowed_or_blocked_extensions")
	attrs := control.Attributes()
	mode, _ := attrs["mode"].(basetypes.StringValue)
	extensions, _ := attrs["extensions"].(basetypes.ListValue)
	riskLevel := attrs["risk_level"]

	if mode.IsNull() || mode.IsUnknown() {
		return
	}

	if mode.ValueString() == "allowByList" && !extensions.IsUnknown() && len(extensions.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("extensions"), "Missing extensions",
			"allowed_or_blocked_extensions sets mode = \"allowByList\" but names none.")
	}
	if mode.ValueString() == "blockByListOrRisk" && !extensions.IsUnknown() && len(extensions.Elements()) == 0 &&
		(riskLevel.IsNull() || riskLevel.IsUnknown()) {
		diags.AddAttributeError(at, "Nothing to block",
			"allowed_or_blocked_extensions sets mode = \"blockByListOrRisk\" but names neither "+
				"extensions nor a risk_level.")
	}
	if mode.ValueString() != "allowByList" && mode.ValueString() != "blockByListOrRisk" &&
		!extensions.IsUnknown() && len(extensions.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("extensions"), "Unused extensions",
			"allowed_or_blocked_extensions names extensions while mode = "+strconv.Quote(mode.ValueString())+
				", which applies to every extension.")
	}

	if mode.ValueString() != "blockByListOrRisk" && !riskLevel.IsNull() && !riskLevel.IsUnknown() {
		diags.AddAttributeError(at.AtName("risk_level"), "Unused risk level",
			"allowed_or_blocked_extensions.risk_level applies only when mode = "+
				"\"blockByListOrRisk\"; it is "+strconv.Quote(mode.ValueString())+".")
	}
}

func validateAuthenticationFactor(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["authentication_factor"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("authentication_factor")
	attrs := control.Attributes()
	method, _ := attrs["method"].(basetypes.StringValue)

	if method.IsNull() || method.IsUnknown() {
		return
	}

	// pin_code.min_length and max_failed_attempts carry schema Defaults, so neither is ever null here.

	identityProviderValue, ok := attrs["identity_provider"].(basetypes.ObjectValuable)
	if ok && !identityProviderValue.IsNull() && !identityProviderValue.IsUnknown() {
		identityProvider, d := identityProviderValue.ToObjectValue(ctx)
		diags.Append(d...)
		if !d.HasError() {
			profileSource, _ := identityProvider.Attributes()["profile_source"].(basetypes.StringValue)
			authProfileId := identityProvider.Attributes()["auth_profile_id"]

			if profileSource.ValueString() == "custom" && authProfileId.IsNull() {
				diags.AddAttributeError(at.AtName("identity_provider").AtName("auth_profile_id"),
					"Missing auth profile",
					"authentication_factor.identity_provider.auth_profile_id is required when "+
						"profile_source = \"custom\".")
			}
			if !profileSource.IsNull() && !profileSource.IsUnknown() && profileSource.ValueString() != "custom" &&
				!authProfileId.IsNull() && !authProfileId.IsUnknown() {
				diags.AddAttributeError(at.AtName("identity_provider").AtName("auth_profile_id"),
					"Unused auth profile",
					"authentication_factor.identity_provider.auth_profile_id applies only when "+
						"profile_source = \"custom\"; it is "+strconv.Quote(profileSource.ValueString())+".")
			}
		}
	}

	passkeyValue, ok := attrs["passkey"].(basetypes.ObjectValuable)
	if ok && !passkeyValue.IsNull() && !passkeyValue.IsUnknown() {
		passkey, d := passkeyValue.ToObjectValue(ctx)
		diags.Append(d...)
		if !d.HasError() && method.ValueString() == "passkey" {
			external, _ := passkey.Attributes()["external_authenticator"].(basetypes.BoolValue)
			internal, _ := passkey.Attributes()["internal_authenticator"].(basetypes.BoolValue)
			externalOff := external.IsNull() || (!external.IsUnknown() && !external.ValueBool())
			internalOff := internal.IsNull() || (!internal.IsUnknown() && !internal.ValueBool())

			if externalOff && internalOff {
				diags.AddAttributeError(at.AtName("passkey"), "No authenticator selected",
					"authentication_factor.passkey turns off both external_authenticator and "+
						"internal_authenticator, leaving nothing to authenticate with.")
			}
		}
	}
}

func validateConcurrentNumberOfDevices(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["concurrent_number_of_devices"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("concurrent_number_of_devices")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	limitMode, _ := attrs["limit_mode"].(basetypes.StringValue)
	maxTotalDevices := attrs["max_total_devices"]
	maxDesktopDevices := attrs["max_desktop_devices"]
	maxMobileDevices := attrs["max_mobile_devices"]

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() == "unlimited" {
		if !limitMode.IsNull() && !limitMode.IsUnknown() {
			diags.AddAttributeError(at.AtName("limit_mode"), "Unused device limit",
				"concurrent_number_of_devices.limit_mode has no effect while action = \"unlimited\".")
		}
		if !maxTotalDevices.IsNull() && !maxTotalDevices.IsUnknown() {
			diags.AddAttributeError(at.AtName("max_total_devices"), "Unused device limit",
				"concurrent_number_of_devices.max_total_devices has no effect while action = \"unlimited\".")
		}
		if !maxDesktopDevices.IsNull() && !maxDesktopDevices.IsUnknown() {
			diags.AddAttributeError(at.AtName("max_desktop_devices"), "Unused device limit",
				"concurrent_number_of_devices.max_desktop_devices has no effect while action = \"unlimited\".")
		}
		if !maxMobileDevices.IsNull() && !maxMobileDevices.IsUnknown() {
			diags.AddAttributeError(at.AtName("max_mobile_devices"), "Unused device limit",
				"concurrent_number_of_devices.max_mobile_devices has no effect while action = \"unlimited\".")
		}
		return
	}

	if limitMode.IsNull() {
		diags.AddAttributeError(at.AtName("limit_mode"), "Missing limit mode",
			"concurrent_number_of_devices sets action = \"limited\" but no limit_mode, so it "+
				"does not say what to count.")
	}

	if limitMode.ValueString() == "byTotalDevices" {
		if maxTotalDevices.IsNull() {
			diags.AddAttributeError(at.AtName("max_total_devices"), "Missing device limit",
				"concurrent_number_of_devices.max_total_devices is required when "+
					"limit_mode = \"byTotalDevices\".")
		}
		if !maxDesktopDevices.IsNull() && !maxDesktopDevices.IsUnknown() {
			diags.AddAttributeError(at.AtName("max_desktop_devices"), "Unused device limit",
				"concurrent_number_of_devices.max_desktop_devices applies only when "+
					"limit_mode = \"byDeviceType\".")
		}
		if !maxMobileDevices.IsNull() && !maxMobileDevices.IsUnknown() {
			diags.AddAttributeError(at.AtName("max_mobile_devices"), "Unused device limit",
				"concurrent_number_of_devices.max_mobile_devices applies only when "+
					"limit_mode = \"byDeviceType\".")
		}
	}

	if limitMode.ValueString() == "byDeviceType" {
		if maxDesktopDevices.IsNull() {
			diags.AddAttributeError(at.AtName("max_desktop_devices"), "Missing device limit",
				"concurrent_number_of_devices.max_desktop_devices is required when "+
					"limit_mode = \"byDeviceType\".")
		}
		if maxMobileDevices.IsNull() {
			diags.AddAttributeError(at.AtName("max_mobile_devices"), "Missing device limit",
				"concurrent_number_of_devices.max_mobile_devices is required when "+
					"limit_mode = \"byDeviceType\".")
		}
		if !maxTotalDevices.IsNull() && !maxTotalDevices.IsUnknown() {
			diags.AddAttributeError(at.AtName("max_total_devices"), "Unused device limit",
				"concurrent_number_of_devices.max_total_devices applies only when "+
					"limit_mode = \"byTotalDevices\".")
		}
	}
}

func validateDNSOverHTTPS(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["dns_over_https"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("dns_over_https")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	failureMode := attrs["failure_mode"]
	resolverUrl := attrs["resolver_url"]

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() == "enable" && failureMode.IsNull() {
		diags.AddAttributeError(at.AtName("failure_mode"), "Missing failure mode",
			"dns_over_https sets action = \"enable\" but no failure_mode, so it does not say "+
				"what to do when resolution fails.")
		return
	}

	if action.ValueString() != "enable" {
		if !failureMode.IsNull() && !failureMode.IsUnknown() {
			diags.AddAttributeError(at.AtName("failure_mode"), "Unused DNS setting",
				"dns_over_https.failure_mode has no effect while action = \"disable\".")
		}
		if !resolverUrl.IsNull() && !resolverUrl.IsUnknown() {
			diags.AddAttributeError(at.AtName("resolver_url"), "Unused DNS setting",
				"dns_over_https.resolver_url has no effect while action = \"disable\".")
		}
	}
}

func validateFlushBrowserData(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["flush_browser_data"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("flush_browser_data")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	trigger, _ := attrs["trigger"].(basetypes.StringValue)
	dataTypes := attrs["data_types"]
	intervalHours := attrs["interval_hours"]

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() != "enable" {
		if !trigger.IsNull() && !trigger.IsUnknown() {
			diags.AddAttributeError(at.AtName("trigger"), "Unused flush setting",
				"flush_browser_data.trigger has no effect while action = \"disable\".")
		}
		if !dataTypes.IsNull() && !dataTypes.IsUnknown() {
			diags.AddAttributeError(at.AtName("data_types"), "Unused flush setting",
				"flush_browser_data.data_types has no effect while action = \"disable\".")
		}
		if !intervalHours.IsNull() && !intervalHours.IsUnknown() {
			diags.AddAttributeError(at.AtName("interval_hours"), "Unused flush setting",
				"flush_browser_data.interval_hours has no effect while action = \"disable\".")
		}
		return
	}

	if trigger.IsNull() {
		diags.AddAttributeError(at.AtName("trigger"), "Missing trigger",
			"flush_browser_data is enabled but sets no trigger, so it does not say when to flush.")
	}
	// An empty data_types is already rejected by the schema's SizeBetween(1, 8).

	if trigger.IsNull() || trigger.IsUnknown() {
		return
	}
	if trigger.ValueString() == "timePeriod" && intervalHours.IsNull() {
		diags.AddAttributeError(at.AtName("interval_hours"), "Missing interval",
			"flush_browser_data.interval_hours is required when trigger = \"timePeriod\".")
	}
	if trigger.ValueString() != "timePeriod" && !intervalHours.IsNull() && !intervalHours.IsUnknown() {
		diags.AddAttributeError(at.AtName("interval_hours"), "Unused interval",
			"flush_browser_data.interval_hours applies only when trigger = \"timePeriod\"; it "+
				"is "+strconv.Quote(trigger.ValueString())+".")
	}
}

func validateLegacyPasswordManager(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["legacy_password_manager"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("legacy_password_manager")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	mfaRequired, _ := attrs["mfa_required"].(basetypes.BoolValue)
	mfaPromptFrequencyMinutes := attrs["mfa_prompt_frequency_minutes"]
	disablePasswordExport := attrs["disable_password_export"]

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() == "disable" {
		if !mfaRequired.IsNull() && !mfaRequired.IsUnknown() {
			diags.AddAttributeError(at.AtName("mfa_required"), "Unused password manager setting",
				"legacy_password_manager.mfa_required has no effect while action = \"disable\".")
		}
		if !mfaPromptFrequencyMinutes.IsNull() && !mfaPromptFrequencyMinutes.IsUnknown() {
			diags.AddAttributeError(at.AtName("mfa_prompt_frequency_minutes"), "Unused password manager setting",
				"legacy_password_manager.mfa_prompt_frequency_minutes has no effect while action = \"disable\".")
		}
		return
	}

	// The mirror image: the API rejects disable_password_export on enable.
	if !disablePasswordExport.IsNull() && !disablePasswordExport.IsUnknown() {
		diags.AddAttributeError(at.AtName("disable_password_export"), "Unused export setting",
			"legacy_password_manager.disable_password_export applies only when "+
				"action = \"disable\".")
	}
	mfaOff := mfaRequired.IsNull() || (!mfaRequired.IsUnknown() && !mfaRequired.ValueBool())
	if !mfaPromptFrequencyMinutes.IsNull() && !mfaPromptFrequencyMinutes.IsUnknown() && mfaOff {
		diags.AddAttributeError(at.AtName("mfa_prompt_frequency_minutes"), "Unused MFA interval",
			"legacy_password_manager.mfa_prompt_frequency_minutes sets how often to re-prompt, "+
				"so it needs mfa_required = true.")
	}
}

func validateAuthenticationServerAllowlist(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["authentication_server_allowlist"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("authentication_server_allowlist")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	includedDomains, _ := attrs["included_domains"].(basetypes.ListValue)

	if action.IsNull() || action.IsUnknown() || includedDomains.IsUnknown() {
		return
	}
	if action.ValueString() == "allowList" && len(includedDomains.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("included_domains"), "Missing included_domains",
			"authentication_server_allowlist sets action = \"allowList\" but names nothing in included_domains.")
	}
	if action.ValueString() != "allowList" && len(includedDomains.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("included_domains"), "Unused included_domains",
			"authentication_server_allowlist.included_domains applies only when action = \"allowList\"; it is "+
				strconv.Quote(action.ValueString())+".")
	}
}

func validateKerberosDelegationAllowlist(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["kerberos_delegation_allowlist"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("kerberos_delegation_allowlist")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	includedDomains, _ := attrs["included_domains"].(basetypes.ListValue)

	if action.IsNull() || action.IsUnknown() || includedDomains.IsUnknown() {
		return
	}
	if action.ValueString() == "allow" && len(includedDomains.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("included_domains"), "Missing included_domains",
			"kerberos_delegation_allowlist sets action = \"allow\" but names nothing in included_domains.")
	}
	if action.ValueString() != "allow" && len(includedDomains.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("included_domains"), "Unused included_domains",
			"kerberos_delegation_allowlist.included_domains applies only when action = \"allow\"; it is "+
				strconv.Quote(action.ValueString())+".")
	}
}

func validateRestrictExtensionHostPermissions(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["restrict_extension_host_permissions"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("restrict_extension_host_permissions")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	includedDomains, _ := attrs["included_domains"].(basetypes.ListValue)

	if action.IsNull() || action.IsUnknown() || includedDomains.IsUnknown() {
		return
	}
	if action.ValueString() == "enableForSpecificDomains" && len(includedDomains.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("included_domains"), "Missing included_domains",
			"restrict_extension_host_permissions sets action = \"enableForSpecificDomains\" but names nothing in included_domains.")
	}
	if action.ValueString() != "enableForSpecificDomains" && len(includedDomains.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("included_domains"), "Unused included_domains",
			"restrict_extension_host_permissions.included_domains applies only when action = \"enableForSpecificDomains\"; it is "+
				strconv.Quote(action.ValueString())+".")
	}
}

func validateBlockExtensionsByPermissions(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["block_extensions_by_permissions"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("block_extensions_by_permissions")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	blockedPermissions, _ := attrs["blocked_permissions"].(basetypes.ListValue)

	if action.IsNull() || action.IsUnknown() || blockedPermissions.IsUnknown() {
		return
	}
	if action.ValueString() == "blockByPermission" && len(blockedPermissions.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("blocked_permissions"), "Missing blocked_permissions",
			"block_extensions_by_permissions sets action = \"blockByPermission\" but names nothing in blocked_permissions.")
	}
	if action.ValueString() != "blockByPermission" && len(blockedPermissions.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("blocked_permissions"), "Unused blocked_permissions",
			"block_extensions_by_permissions.blocked_permissions applies only when action = \"blockByPermission\"; it is "+
				strconv.Quote(action.ValueString())+".")
	}
}

func validateOpenLinksInExternalApps(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["open_links_in_external_apps"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("open_links_in_external_apps")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	allowedApps, _ := attrs["allowed_apps"].(basetypes.ListValue)

	if action.IsNull() || action.IsUnknown() || allowedApps.IsUnknown() {
		return
	}
	if action.ValueString() == "allowSpecificApps" && len(allowedApps.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("allowed_apps"), "Missing allowed_apps",
			"open_links_in_external_apps sets action = \"allowSpecificApps\" but names nothing in allowed_apps.")
	}
	if action.ValueString() != "allowSpecificApps" && len(allowedApps.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("allowed_apps"), "Unused allowed_apps",
			"open_links_in_external_apps.allowed_apps applies only when action = \"allowSpecificApps\"; it is "+
				strconv.Quote(action.ValueString())+".")
	}
}

func validateBrowserLock(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["browser_lock"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("browser_lock")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	idleTimeoutMinutes := attrs["idle_timeout_minutes"]

	if action.ValueString() == "disable" && !idleTimeoutMinutes.IsNull() && !idleTimeoutMinutes.IsUnknown() {
		diags.AddAttributeError(at.AtName("idle_timeout_minutes"), "Unused control setting",
			"browser_lock.idle_timeout_minutes has no effect while action = \"disable\".")
	}
}

func validateSessionRefresh(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["session_refresh"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("session_refresh")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	maxSessionDuration := attrs["max_session_duration"]
	onBrowserClosed := attrs["on_browser_closed"]

	if action.ValueString() != "disable" {
		return
	}
	if !maxSessionDuration.IsNull() && !maxSessionDuration.IsUnknown() {
		diags.AddAttributeError(at.AtName("max_session_duration"), "Unused control setting",
			"session_refresh.max_session_duration has no effect while action = \"disable\".")
	}
	if !onBrowserClosed.IsNull() && !onBrowserClosed.IsUnknown() {
		diags.AddAttributeError(at.AtName("on_browser_closed"), "Unused control setting",
			"session_refresh.on_browser_closed has no effect while action = \"disable\".")
	}
}

func validateBrowserSelfProtection(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["browser_self_protection"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("browser_self_protection")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	enforcement := attrs["enforcement"]

	if action.ValueString() == "disable" && !enforcement.IsNull() && !enforcement.IsUnknown() {
		diags.AddAttributeError(at.AtName("enforcement"), "Unused control setting",
			"browser_self_protection.enforcement has no effect while action = \"disable\".")
	}
	if action.ValueString() == "enable" && enforcement.IsNull() {
		diags.AddAttributeError(at.AtName("enforcement"), "Missing enforcement",
			"browser_self_protection is enabled but sets no enforcement, so it does not say "+
				"what to do.")
	}
}
