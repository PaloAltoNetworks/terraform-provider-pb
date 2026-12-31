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

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

// Runs offline, before Configure, so nothing here may call the API.
// No ConfigValidators: resourcevalidator reports on every null path and has no
// concept of an absent parent, and every control is an Optional parent.
// An unknown value is never a violation: it may yet resolve to a valid one.
// Every object is read through its generated type, so a renamed attribute fails
// to compile or returns an error instead of silently reading as null.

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

func validateControls(ctx context.Context, controlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlsObject.IsNull() || controlsObject.IsUnknown() {
		return
	}
	controls, d := gen.NewControlsValue(gen.ControlsValue{}.AttributeTypes(ctx), controlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	validateAllowedPrinters(ctx, controls.AllowedPrinters, diags)
	validateAllowedOrBlockedExtensions(ctx, controls.AllowedOrBlockedExtensions, diags)
	validateAuthenticationFactor(ctx, controls.AuthenticationFactor, diags)
	validateConcurrentNumberOfDevices(ctx, controls.ConcurrentNumberOfDevices, diags)
	validateDNSOverHTTPS(ctx, controls.DnsOverHttps, diags)
	validateFlushBrowserData(ctx, controls.FlushBrowserData, diags)
	validateLegacyPasswordManager(ctx, controls.LegacyPasswordManager, diags)
	validateAuthenticationServerAllowlist(ctx, controls.AuthenticationServerAllowlist, diags)
	validateKerberosDelegationAllowlist(ctx, controls.KerberosDelegationAllowlist, diags)
	validateRestrictExtensionHostPermissions(ctx, controls.RestrictExtensionHostPermissions, diags)
	validateBlockExtensionsByPermissions(ctx, controls.BlockExtensionsByPermissions, diags)
	validateOpenLinksInExternalApps(ctx, controls.OpenLinksInExternalApps, diags)
	validateBrowserLock(ctx, controls.BrowserLock, diags)
	validateSessionRefresh(ctx, controls.SessionRefresh, diags)
	validateBrowserSelfProtection(ctx, controls.BrowserSelfProtection, diags)
}

func validateAllowedPrinters(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewAllowedPrintersValue(gen.AllowedPrintersValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("allowed_printers")

	if control.Action.IsNull() || control.Action.IsUnknown() {
		return
	}

	if control.Action.ValueString() == "allowSpecific" && !control.AllowedPrinters.IsUnknown() && len(control.AllowedPrinters.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("allowed_printers"), "Missing printers",
			"allowed_printers sets action = \"allowSpecific\" but names no printers, so it "+
				"would allow none.")
	}
	if control.Action.ValueString() == "allowAny" && !control.AllowedPrinters.IsUnknown() && len(control.AllowedPrinters.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("allowed_printers"), "Unused printers",
			"allowed_printers names printers while action = \"allowAny\", which allows every "+
				"printer.")
	}

	// Under allowAny the API rejects false but accepts true and drops it. TW-51900: the API should reject both.
	if control.Action.ValueString() == "allowAny" && !control.AllowSaveAsPdf.IsNull() && !control.AllowSaveAsPdf.IsUnknown() {
		diags.AddAttributeError(at.AtName("allow_save_as_pdf"), "Unused print option",
			"allowed_printers.allow_save_as_pdf applies only when action = \"allowSpecific\". "+
				"Under \"allowAny\" the API discards it and returns nothing, which fails the apply.")
	}
}

func validateAllowedOrBlockedExtensions(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewAllowedOrBlockedExtensionsValue(gen.AllowedOrBlockedExtensionsValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("allowed_or_blocked_extensions")
	mode := control.Mode

	if mode.IsNull() || mode.IsUnknown() {
		return
	}

	if mode.ValueString() == "allowByList" && !control.Extensions.IsUnknown() && len(control.Extensions.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("extensions"), "Missing extensions",
			"allowed_or_blocked_extensions sets mode = \"allowByList\" but names none.")
	}
	if mode.ValueString() == "blockByListOrRisk" && !control.Extensions.IsUnknown() && len(control.Extensions.Elements()) == 0 &&
		(control.RiskLevel.IsNull() || control.RiskLevel.IsUnknown()) {
		diags.AddAttributeError(at, "Nothing to block",
			"allowed_or_blocked_extensions sets mode = \"blockByListOrRisk\" but names neither "+
				"extensions nor a risk_level.")
	}
	if mode.ValueString() != "allowByList" && mode.ValueString() != "blockByListOrRisk" &&
		!control.Extensions.IsUnknown() && len(control.Extensions.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("extensions"), "Unused extensions",
			"allowed_or_blocked_extensions names extensions while mode = "+strconv.Quote(mode.ValueString())+
				", which applies to every extension.")
	}

	if mode.ValueString() != "blockByListOrRisk" && !control.RiskLevel.IsNull() && !control.RiskLevel.IsUnknown() {
		diags.AddAttributeError(at.AtName("risk_level"), "Unused risk level",
			"allowed_or_blocked_extensions.risk_level applies only when mode = "+
				"\"blockByListOrRisk\"; it is "+strconv.Quote(mode.ValueString())+".")
	}
}

func validateAuthenticationFactor(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewAuthenticationFactorValue(gen.AuthenticationFactorValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("authentication_factor")
	method := control.Method

	if method.IsNull() || method.IsUnknown() {
		return
	}

	// pin_code.min_length and max_failed_attempts need no check: the server fills them in when left out.

	if !control.IdentityProvider.IsNull() && !control.IdentityProvider.IsUnknown() {
		identityProvider, d := gen.NewIdentityProviderValue(gen.IdentityProviderValue{}.AttributeTypes(ctx), control.IdentityProvider.Attributes())
		diags.Append(d...)
		if !d.HasError() {
			profileSource := identityProvider.ProfileSource
			authProfileId := identityProvider.AuthProfileId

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

	if !control.Passkey.IsNull() && !control.Passkey.IsUnknown() {
		passkey, d := gen.NewPasskeyValue(gen.PasskeyValue{}.AttributeTypes(ctx), control.Passkey.Attributes())
		diags.Append(d...)
		if !d.HasError() && method.ValueString() == "passkey" {
			external := passkey.ExternalAuthenticator
			internal := passkey.InternalAuthenticator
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

func validateConcurrentNumberOfDevices(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewConcurrentNumberOfDevicesValue(gen.ConcurrentNumberOfDevicesValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("concurrent_number_of_devices")
	action := control.Action
	limitMode := control.LimitMode
	maxTotalDevices := control.MaxTotalDevices
	maxDesktopDevices := control.MaxDesktopDevices
	maxMobileDevices := control.MaxMobileDevices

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

	if limitMode.ValueString() == limitModeByTotalDevices {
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

	if limitMode.ValueString() == limitModeByDeviceType {
		// A null limit means no limit for that device type, but the API rejects both null.
		// Unknown is not null: an unknown limit may still be set at apply.
		if maxDesktopDevices.IsNull() && maxMobileDevices.IsNull() {
			diags.AddAttributeError(at, "Missing device limit",
				"concurrent_number_of_devices sets limit_mode = \"byDeviceType\" but neither "+
					"max_desktop_devices nor max_mobile_devices. Set at least one; leave the other "+
					"unset for no limit on that device type.")
		}
		// 0 blocks a device type; the API rejects blocking both (apispec.yml, maxDesktopDevices).
		desktopBlocked := !maxDesktopDevices.IsNull() && !maxDesktopDevices.IsUnknown() && maxDesktopDevices.ValueInt64() == 0
		mobileBlocked := !maxMobileDevices.IsNull() && !maxMobileDevices.IsUnknown() && maxMobileDevices.ValueInt64() == 0
		if desktopBlocked && mobileBlocked {
			diags.AddAttributeError(at, "Every device blocked",
				"concurrent_number_of_devices sets both max_desktop_devices and max_mobile_devices to 0, "+
					"which blocks every device. At least one device type must allow 1 or more devices; "+
					"leave a limit unset for no limit on that device type.")
		}
		if !maxTotalDevices.IsNull() && !maxTotalDevices.IsUnknown() {
			diags.AddAttributeError(at.AtName("max_total_devices"), "Unused device limit",
				"concurrent_number_of_devices.max_total_devices applies only when "+
					"limit_mode = \"byTotalDevices\".")
		}
	}
}

func validateDNSOverHTTPS(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewDnsOverHttpsValue(gen.DnsOverHttpsValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("dns_over_https")
	action := control.Action

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() == "enable" && control.FailureMode.IsNull() {
		diags.AddAttributeError(at.AtName("failure_mode"), "Missing failure mode",
			"dns_over_https sets action = \"enable\" but no failure_mode, so it does not say "+
				"what to do when resolution fails.")
		return
	}

	if action.ValueString() != "enable" {
		if !control.FailureMode.IsNull() && !control.FailureMode.IsUnknown() {
			diags.AddAttributeError(at.AtName("failure_mode"), "Unused DNS setting",
				"dns_over_https.failure_mode has no effect while action = \"disable\".")
		}
		if !control.ResolverUrl.IsNull() && !control.ResolverUrl.IsUnknown() {
			diags.AddAttributeError(at.AtName("resolver_url"), "Unused DNS setting",
				"dns_over_https.resolver_url has no effect while action = \"disable\".")
		}
	}
}

func validateFlushBrowserData(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewFlushBrowserDataValue(gen.FlushBrowserDataValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("flush_browser_data")
	action := control.Action
	trigger := control.Trigger

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() != "enable" {
		if !trigger.IsNull() && !trigger.IsUnknown() {
			diags.AddAttributeError(at.AtName("trigger"), "Unused flush setting",
				"flush_browser_data.trigger has no effect while action = \"disable\".")
		}
		if !control.DataTypes.IsNull() && !control.DataTypes.IsUnknown() {
			diags.AddAttributeError(at.AtName("data_types"), "Unused flush setting",
				"flush_browser_data.data_types has no effect while action = \"disable\".")
		}
		if !control.IntervalHours.IsNull() && !control.IntervalHours.IsUnknown() {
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
	if trigger.ValueString() == "timePeriod" && control.IntervalHours.IsNull() {
		diags.AddAttributeError(at.AtName("interval_hours"), "Missing interval",
			"flush_browser_data.interval_hours is required when trigger = \"timePeriod\".")
	}
	if trigger.ValueString() != "timePeriod" && !control.IntervalHours.IsNull() && !control.IntervalHours.IsUnknown() {
		diags.AddAttributeError(at.AtName("interval_hours"), "Unused interval",
			"flush_browser_data.interval_hours applies only when trigger = \"timePeriod\"; it "+
				"is "+strconv.Quote(trigger.ValueString())+".")
	}
}

func validateLegacyPasswordManager(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewLegacyPasswordManagerValue(gen.LegacyPasswordManagerValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("legacy_password_manager")
	action := control.Action
	mfaRequired := control.MfaRequired
	mfaPromptFrequencyMinutes := control.MfaPromptFrequencyMinutes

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
	if !control.DisablePasswordExport.IsNull() && !control.DisablePasswordExport.IsUnknown() {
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

func validateAuthenticationServerAllowlist(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewAuthenticationServerAllowlistValue(gen.AuthenticationServerAllowlistValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("authentication_server_allowlist")
	action := control.Action
	includedDomains := control.IncludedDomains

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

func validateKerberosDelegationAllowlist(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewKerberosDelegationAllowlistValue(gen.KerberosDelegationAllowlistValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("kerberos_delegation_allowlist")
	action := control.Action
	includedDomains := control.IncludedDomains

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

func validateRestrictExtensionHostPermissions(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewRestrictExtensionHostPermissionsValue(gen.RestrictExtensionHostPermissionsValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("restrict_extension_host_permissions")
	action := control.Action
	includedDomains := control.IncludedDomains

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

func validateBlockExtensionsByPermissions(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewBlockExtensionsByPermissionsValue(gen.BlockExtensionsByPermissionsValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("block_extensions_by_permissions")
	action := control.Action
	blockedPermissions := control.BlockedPermissions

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

func validateOpenLinksInExternalApps(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewOpenLinksInExternalAppsValue(gen.OpenLinksInExternalAppsValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("open_links_in_external_apps")
	action := control.Action
	allowedApps := control.AllowedApps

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

func validateBrowserLock(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewBrowserLockValue(gen.BrowserLockValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("browser_lock")

	if control.Action.ValueString() == "disable" && !control.IdleTimeoutMinutes.IsNull() && !control.IdleTimeoutMinutes.IsUnknown() {
		diags.AddAttributeError(at.AtName("idle_timeout_minutes"), "Unused control setting",
			"browser_lock.idle_timeout_minutes has no effect while action = \"disable\".")
	}
}

func validateSessionRefresh(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewSessionRefreshValue(gen.SessionRefreshValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("session_refresh")

	if control.Action.ValueString() != "disable" {
		return
	}
	if !control.MaxSessionDuration.IsNull() && !control.MaxSessionDuration.IsUnknown() {
		diags.AddAttributeError(at.AtName("max_session_duration"), "Unused control setting",
			"session_refresh.max_session_duration has no effect while action = \"disable\".")
	}
	if !control.OnBrowserClosed.IsNull() && !control.OnBrowserClosed.IsUnknown() {
		diags.AddAttributeError(at.AtName("on_browser_closed"), "Unused control setting",
			"session_refresh.on_browser_closed has no effect while action = \"disable\".")
	}
	if !control.InactivityTimeout.IsNull() && !control.InactivityTimeout.IsUnknown() {
		diags.AddAttributeError(at.AtName("inactivity_timeout"), "Unused control setting",
			"session_refresh.inactivity_timeout has no effect while action = \"disable\".")
	}
}

func validateBrowserSelfProtection(ctx context.Context, controlObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlObject.IsNull() || controlObject.IsUnknown() {
		return
	}
	control, d := gen.NewBrowserSelfProtectionValue(gen.BrowserSelfProtectionValue{}.AttributeTypes(ctx), controlObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("browser_self_protection")

	if control.Action.ValueString() == "disable" && !control.Enforcement.IsNull() && !control.Enforcement.IsUnknown() {
		diags.AddAttributeError(at.AtName("enforcement"), "Unused control setting",
			"browser_self_protection.enforcement has no effect while action = \"disable\".")
	}
	if control.Action.ValueString() == "enable" && control.Enforcement.IsNull() {
		diags.AddAttributeError(at.AtName("enforcement"), "Missing enforcement",
			"browser_self_protection is enabled but sets no enforcement, so it does not say "+
				"what to do.")
	}
}
