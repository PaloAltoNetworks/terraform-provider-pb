// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
)

// controlsBody is the `controls` object. Every field is omitempty: the API takes
// only the controls actually configured, and requires at least one
// (minProperties: 1). The same shape is returned by the GET, so this type is also
// the decode target for a response.
type controlsBody struct {
	AdvancedBrowserProtection         *actionBody                            `tfsdk:"advanced_browser_protection" json:"advancedBrowserProtection,omitempty"`
	AllowedOrBlockedExtensions        *allowedOrBlockedExtensionsBody        `tfsdk:"allowed_or_blocked_extensions" json:"allowedOrBlockedExtensions,omitempty"`
	AllowedPrinters                   *allowedPrintersBody                   `tfsdk:"allowed_printers" json:"allowedPrinters,omitempty"`
	AuthenticationFactor              *authenticationFactorBody              `tfsdk:"authentication_factor" json:"authenticationFactor,omitempty"`
	AuthenticationServerAllowlist     *includedDomainsBody                   `tfsdk:"authentication_server_allowlist" json:"authenticationServerAllowlist,omitempty"`
	AutofillOfCreditCards             *actionBody                            `tfsdk:"autofill_of_credit_cards" json:"autofillOfCreditCards,omitempty"`
	AutofillOfForms                   *actionBody                            `tfsdk:"autofill_of_forms" json:"autofillOfForms,omitempty"`
	BasicAuthenticationOverHttp       *actionBody                            `tfsdk:"basic_authentication_over_http" json:"basicAuthenticationOverHttp,omitempty"`
	BlockExtensionsByPermissions      *blockExtensionsByPermissionsBody      `tfsdk:"block_extensions_by_permissions" json:"blockExtensionsByPermissions,omitempty"`
	BrowserHistory                    *actionBody                            `tfsdk:"browser_history" json:"browserHistory,omitempty"`
	BrowserLock                       *browserLockBody                       `tfsdk:"browser_lock" json:"browserLock,omitempty"`
	BrowserSelfProtection             *browserSelfProtectionBody             `tfsdk:"browser_self_protection" json:"browserSelfProtection,omitempty"`
	Cast                              *actionBody                            `tfsdk:"cast" json:"cast,omitempty"`
	ConcurrentNumberOfDevices         *concurrentNumberOfDevicesBody         `tfsdk:"concurrent_number_of_devices" json:"concurrentNumberOfDevices,omitempty"`
	Cookies                           *cookiesBody                           `tfsdk:"cookies" json:"cookies,omitempty"`
	CookiesProtection                 *actionBody                            `tfsdk:"cookies_protection" json:"cookiesProtection,omitempty"`
	DeveloperToolsForExtensions       *actionBody                            `tfsdk:"developer_tools_for_extensions" json:"developerToolsForExtensions,omitempty"`
	DnsOverHttps                      *dnsOverHttpsBody                      `tfsdk:"dns_over_https" json:"dnsOverHttps,omitempty"`
	EndProcessViaTaskManager          *actionBody                            `tfsdk:"end_process_via_task_manager" json:"endProcessViaTaskManager,omitempty"`
	EnhancedTrackingProtection        *enhancedTrackingProtectionBody        `tfsdk:"enhanced_tracking_protection" json:"enhancedTrackingProtection,omitempty"`
	FileSystemApi                     *actionBody                            `tfsdk:"file_system_api" json:"fileSystemApi,omitempty"`
	FlushBrowserData                  *flushBrowserDataBody                  `tfsdk:"flush_browser_data" json:"flushBrowserData,omitempty"`
	ForceHttps                        *forceHttpsBody                        `tfsdk:"force_https" json:"forceHttps,omitempty"`
	GoogleCloudPrint                  *actionBody                            `tfsdk:"google_cloud_print" json:"googleCloudPrint,omitempty"`
	HardwareBackedKeysProtection      *actionBody                            `tfsdk:"hardware_backed_keys_protection" json:"hardwareBackedKeysProtection,omitempty"`
	HideSensitiveDataFromExtensions   *actionBody                            `tfsdk:"hide_sensitive_data_from_extensions" json:"hideSensitiveDataFromExtensions,omitempty"`
	InternetExplorerCompatibilityMode *internetExplorerCompatibilityModeBody `tfsdk:"internet_explorer_compatibility_mode" json:"internetExplorerCompatibilityMode,omitempty"`
	JavaScriptRunningFromOmnibox      *actionBody                            `tfsdk:"java_script_running_from_omnibox" json:"javaScriptRunningFromOmnibox,omitempty"`
	JavaScriptV8jitAndWebAssembly     *excludedDomainsBody                   `tfsdk:"java_script_v8jit_and_web_assembly" json:"javaScriptV8JitAndWebAssembly,omitempty"`
	KerberosDelegationAllowlist       *includedDomainsBody                   `tfsdk:"kerberos_delegation_allowlist" json:"kerberosDelegationAllowlist,omitempty"`
	KeyloggingProtection              *keyloggingProtectionBody              `tfsdk:"keylogging_protection" json:"keyloggingProtection,omitempty"`
	LaunchingExternalApplications     *launchingExternalApplicationsBody     `tfsdk:"launching_external_applications" json:"launchingExternalApplications,omitempty"`
	LegacyPasswordManager             *legacyPasswordManagerBody             `tfsdk:"legacy_password_manager" json:"legacyPasswordManager,omitempty"`
	LocalFonts                        *actionBody                            `tfsdk:"local_fonts" json:"localFonts,omitempty"`
	LocalNetworkAccessRestrictions    *localNetworkAccessRestrictionsBody    `tfsdk:"local_network_access_restrictions" json:"localNetworkAccessRestrictions,omitempty"`
	MobilePasswordSaving              *actionBody                            `tfsdk:"mobile_password_saving" json:"mobilePasswordSaving,omitempty"`
	NativeMessagingHosts              *actionBody                            `tfsdk:"native_messaging_hosts" json:"nativeMessagingHosts,omitempty"`
	Notifications                     *excludedDomainsBody                   `tfsdk:"notifications" json:"notifications,omitempty"`
	OpenLinksInExternalApps           *openLinksInExternalAppsBody           `tfsdk:"open_links_in_external_apps" json:"openLinksInExternalApps,omitempty"`
	PagesWithInsecureContent          *excludedDomainsBody                   `tfsdk:"pages_with_insecure_content" json:"pagesWithInsecureContent,omitempty"`
	PagesWithSslErrors                *actionBody                            `tfsdk:"pages_with_ssl_errors" json:"pagesWithSslErrors,omitempty"`
	PasswordManager                   *passwordManagerBody                   `tfsdk:"password_manager" json:"passwordManager,omitempty"`
	Pdfium                            *actionBody                            `tfsdk:"pdfium" json:"pdfium,omitempty"`
	Popups                            *excludedDomainsBody                   `tfsdk:"popups" json:"popups,omitempty"`
	PostQuantumKeySecurity            *actionBody                            `tfsdk:"post_quantum_key_security" json:"postQuantumKeySecurity,omitempty"`
	PrintPreview                      *actionBody                            `tfsdk:"print_preview" json:"printPreview,omitempty"`
	QuicProtocol                      *actionBody                            `tfsdk:"quic_protocol" json:"quicProtocol,omitempty"`
	RemoteDebugging                   *actionBody                            `tfsdk:"remote_debugging" json:"remoteDebugging,omitempty"`
	RemoteHostFirewallTraversal       *actionBody                            `tfsdk:"remote_host_firewall_traversal" json:"remoteHostFirewallTraversal,omitempty"`
	RestrictExtensionHostPermissions  *includedDomainsBody                   `tfsdk:"restrict_extension_host_permissions" json:"restrictExtensionHostPermissions,omitempty"`
	SensorsApi                        *actionBody                            `tfsdk:"sensors_api" json:"sensorsApi,omitempty"`
	SessionRefresh                    *sessionRefreshBody                    `tfsdk:"session_refresh" json:"sessionRefresh,omitempty"`
	StrictOriginIsolation             *actionBody                            `tfsdk:"strict_origin_isolation" json:"strictOriginIsolation,omitempty"`
	ThirdPartyCookies                 *actionBody                            `tfsdk:"third_party_cookies" json:"thirdPartyCookies,omitempty"`
	TrustedCertificateAuthorities     *trustedCertificateAuthoritiesBody     `tfsdk:"trusted_certificate_authorities" json:"trustedCertificateAuthorities,omitempty"`
	UserDataDirectoryProtection       *actionBody                            `tfsdk:"user_data_directory_protection" json:"userDataDirectoryProtection,omitempty"`
	WebBluetoothApi                   *actionBody                            `tfsdk:"web_bluetooth_api" json:"webBluetoothApi,omitempty"`
	WebClipboardApi                   *actionBody                            `tfsdk:"web_clipboard_api" json:"webClipboardApi,omitempty"`
	WebGlApi                          *actionBody                            `tfsdk:"web_gl_api" json:"webGlApi,omitempty"`
	WebHidApi                         *actionBody                            `tfsdk:"web_hid_api" json:"webHidApi,omitempty"`
	WebRtc                            *excludedDomainsBody                   `tfsdk:"web_rtc" json:"webRtc,omitempty"`
	WebSerialApi                      *actionBody                            `tfsdk:"web_serial_api" json:"webSerialApi,omitempty"`
	WebUsbApi                         *actionBody                            `tfsdk:"web_usb_api" json:"webUsbApi,omitempty"`
}

// controlsToBody translates the planned controls into the request payload.
// Returns nil when no controls block is configured.
func controlsToBody(ctx context.Context, c gen.ControlsValue, diags *diag.Diagnostics) *controlsBody {
	if c.IsNull() || c.IsUnknown() {
		return nil
	}
	return &controlsBody{
		AdvancedBrowserProtection:         actionToBody(ctx, c.AdvancedBrowserProtection, diags),
		AllowedOrBlockedExtensions:        allowedOrBlockedExtensionsToBody(ctx, c.AllowedOrBlockedExtensions, diags),
		AllowedPrinters:                   allowedPrintersToBody(ctx, c.AllowedPrinters, diags),
		AuthenticationFactor:              authenticationFactorToBody(ctx, c.AuthenticationFactor, diags),
		AuthenticationServerAllowlist:     includedDomainsToBody(ctx, c.AuthenticationServerAllowlist, diags),
		AutofillOfCreditCards:             actionToBody(ctx, c.AutofillOfCreditCards, diags),
		AutofillOfForms:                   actionToBody(ctx, c.AutofillOfForms, diags),
		BasicAuthenticationOverHttp:       actionToBody(ctx, c.BasicAuthenticationOverHttp, diags),
		BlockExtensionsByPermissions:      blockExtensionsByPermissionsToBody(ctx, c.BlockExtensionsByPermissions, diags),
		BrowserHistory:                    actionToBody(ctx, c.BrowserHistory, diags),
		BrowserLock:                       browserLockToBody(ctx, c.BrowserLock, diags),
		BrowserSelfProtection:             browserSelfProtectionToBody(ctx, c.BrowserSelfProtection, diags),
		Cast:                              actionToBody(ctx, c.Cast, diags),
		ConcurrentNumberOfDevices:         concurrentNumberOfDevicesToBody(ctx, c.ConcurrentNumberOfDevices, diags),
		Cookies:                           cookiesToBody(ctx, c.Cookies, diags),
		CookiesProtection:                 actionToBody(ctx, c.CookiesProtection, diags),
		DeveloperToolsForExtensions:       actionToBody(ctx, c.DeveloperToolsForExtensions, diags),
		DnsOverHttps:                      dnsOverHttpsToBody(ctx, c.DnsOverHttps, diags),
		EndProcessViaTaskManager:          actionToBody(ctx, c.EndProcessViaTaskManager, diags),
		EnhancedTrackingProtection:        enhancedTrackingProtectionToBody(ctx, c.EnhancedTrackingProtection, diags),
		FileSystemApi:                     actionToBody(ctx, c.FileSystemApi, diags),
		FlushBrowserData:                  flushBrowserDataToBody(ctx, c.FlushBrowserData, diags),
		ForceHttps:                        forceHttpsToBody(ctx, c.ForceHttps, diags),
		GoogleCloudPrint:                  actionToBody(ctx, c.GoogleCloudPrint, diags),
		HardwareBackedKeysProtection:      actionToBody(ctx, c.HardwareBackedKeysProtection, diags),
		HideSensitiveDataFromExtensions:   actionToBody(ctx, c.HideSensitiveDataFromExtensions, diags),
		InternetExplorerCompatibilityMode: internetExplorerCompatibilityModeToBody(ctx, c.InternetExplorerCompatibilityMode, diags),
		JavaScriptRunningFromOmnibox:      actionToBody(ctx, c.JavaScriptRunningFromOmnibox, diags),
		JavaScriptV8jitAndWebAssembly:     excludedDomainsToBody(ctx, c.JavaScriptV8jitAndWebAssembly, diags),
		KerberosDelegationAllowlist:       includedDomainsToBody(ctx, c.KerberosDelegationAllowlist, diags),
		KeyloggingProtection:              keyloggingProtectionToBody(ctx, c.KeyloggingProtection, diags),
		LaunchingExternalApplications:     launchingExternalApplicationsToBody(ctx, c.LaunchingExternalApplications, diags),
		LegacyPasswordManager:             legacyPasswordManagerToBody(ctx, c.LegacyPasswordManager, diags),
		LocalFonts:                        actionToBody(ctx, c.LocalFonts, diags),
		LocalNetworkAccessRestrictions:    localNetworkAccessRestrictionsToBody(ctx, c.LocalNetworkAccessRestrictions, diags),
		MobilePasswordSaving:              actionToBody(ctx, c.MobilePasswordSaving, diags),
		NativeMessagingHosts:              actionToBody(ctx, c.NativeMessagingHosts, diags),
		Notifications:                     excludedDomainsToBody(ctx, c.Notifications, diags),
		OpenLinksInExternalApps:           openLinksInExternalAppsToBody(ctx, c.OpenLinksInExternalApps, diags),
		PagesWithInsecureContent:          excludedDomainsToBody(ctx, c.PagesWithInsecureContent, diags),
		PagesWithSslErrors:                actionToBody(ctx, c.PagesWithSslErrors, diags),
		PasswordManager:                   passwordManagerToBody(ctx, c.PasswordManager, diags),
		Pdfium:                            actionToBody(ctx, c.Pdfium, diags),
		Popups:                            excludedDomainsToBody(ctx, c.Popups, diags),
		PostQuantumKeySecurity:            actionToBody(ctx, c.PostQuantumKeySecurity, diags),
		PrintPreview:                      actionToBody(ctx, c.PrintPreview, diags),
		QuicProtocol:                      actionToBody(ctx, c.QuicProtocol, diags),
		RemoteDebugging:                   actionToBody(ctx, c.RemoteDebugging, diags),
		RemoteHostFirewallTraversal:       actionToBody(ctx, c.RemoteHostFirewallTraversal, diags),
		RestrictExtensionHostPermissions:  includedDomainsToBody(ctx, c.RestrictExtensionHostPermissions, diags),
		SensorsApi:                        actionToBody(ctx, c.SensorsApi, diags),
		SessionRefresh:                    sessionRefreshToBody(ctx, c.SessionRefresh, diags),
		StrictOriginIsolation:             actionToBody(ctx, c.StrictOriginIsolation, diags),
		ThirdPartyCookies:                 actionToBody(ctx, c.ThirdPartyCookies, diags),
		TrustedCertificateAuthorities:     trustedCertificateAuthoritiesToBody(ctx, c.TrustedCertificateAuthorities, diags),
		UserDataDirectoryProtection:       actionToBody(ctx, c.UserDataDirectoryProtection, diags),
		WebBluetoothApi:                   actionToBody(ctx, c.WebBluetoothApi, diags),
		WebClipboardApi:                   actionToBody(ctx, c.WebClipboardApi, diags),
		WebGlApi:                          actionToBody(ctx, c.WebGlApi, diags),
		WebHidApi:                         actionToBody(ctx, c.WebHidApi, diags),
		WebRtc:                            excludedDomainsToBody(ctx, c.WebRtc, diags),
		WebSerialApi:                      actionToBody(ctx, c.WebSerialApi, diags),
		WebUsbApi:                         actionToBody(ctx, c.WebUsbApi, diags),
	}
}

// controlsToState builds state from what was sent and what came back. Each
// control prefers the response and falls back to what was sent, because the API
// accepts fields it never echoes; see the note in security_rule_controls.go.
// It takes the attribute types rather than naming a generated package and
// returns a plain object, so the resource and the data source — which have
// separate generated copies of all 79 types — share one implementation.
func controlsToState(ctx context.Context, sent, got *controlsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if sent == nil && got == nil {
		return types.ObjectNull(attrTypes)
	}
	if sent == nil {
		sent = &controlsBody{}
	}
	if got == nil {
		got = &controlsBody{}
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"advanced_browser_protection":          actionToState(sent.AdvancedBrowserProtection, got.AdvancedBrowserProtection, childTypes(attrTypes, "advanced_browser_protection"), diags),
		"allowed_or_blocked_extensions":        allowedOrBlockedExtensionsToState(ctx, sent.AllowedOrBlockedExtensions, got.AllowedOrBlockedExtensions, childTypes(attrTypes, "allowed_or_blocked_extensions"), diags),
		"allowed_printers":                     allowedPrintersToState(sent.AllowedPrinters, got.AllowedPrinters, childTypes(attrTypes, "allowed_printers"), diags),
		"authentication_factor":                authenticationFactorToState(sent.AuthenticationFactor, got.AuthenticationFactor, childTypes(attrTypes, "authentication_factor"), diags),
		"authentication_server_allowlist":      includedDomainsToState(sent.AuthenticationServerAllowlist, got.AuthenticationServerAllowlist, childTypes(attrTypes, "authentication_server_allowlist"), diags),
		"autofill_of_credit_cards":             actionToState(sent.AutofillOfCreditCards, got.AutofillOfCreditCards, childTypes(attrTypes, "autofill_of_credit_cards"), diags),
		"autofill_of_forms":                    actionToState(sent.AutofillOfForms, got.AutofillOfForms, childTypes(attrTypes, "autofill_of_forms"), diags),
		"basic_authentication_over_http":       actionToState(sent.BasicAuthenticationOverHttp, got.BasicAuthenticationOverHttp, childTypes(attrTypes, "basic_authentication_over_http"), diags),
		"block_extensions_by_permissions":      blockExtensionsByPermissionsToState(sent.BlockExtensionsByPermissions, got.BlockExtensionsByPermissions, childTypes(attrTypes, "block_extensions_by_permissions"), diags),
		"browser_history":                      actionToState(sent.BrowserHistory, got.BrowserHistory, childTypes(attrTypes, "browser_history"), diags),
		"browser_lock":                         browserLockToState(sent.BrowserLock, got.BrowserLock, childTypes(attrTypes, "browser_lock"), diags),
		"browser_self_protection":              browserSelfProtectionToState(sent.BrowserSelfProtection, got.BrowserSelfProtection, childTypes(attrTypes, "browser_self_protection"), diags),
		"cast":                                 actionToState(sent.Cast, got.Cast, childTypes(attrTypes, "cast"), diags),
		"concurrent_number_of_devices":         concurrentNumberOfDevicesToState(sent.ConcurrentNumberOfDevices, got.ConcurrentNumberOfDevices, childTypes(attrTypes, "concurrent_number_of_devices"), diags),
		"cookies":                              cookiesToState(sent.Cookies, got.Cookies, childTypes(attrTypes, "cookies"), diags),
		"cookies_protection":                   actionToState(sent.CookiesProtection, got.CookiesProtection, childTypes(attrTypes, "cookies_protection"), diags),
		"developer_tools_for_extensions":       actionToState(sent.DeveloperToolsForExtensions, got.DeveloperToolsForExtensions, childTypes(attrTypes, "developer_tools_for_extensions"), diags),
		"dns_over_https":                       dnsOverHttpsToState(sent.DnsOverHttps, got.DnsOverHttps, childTypes(attrTypes, "dns_over_https"), diags),
		"end_process_via_task_manager":         actionToState(sent.EndProcessViaTaskManager, got.EndProcessViaTaskManager, childTypes(attrTypes, "end_process_via_task_manager"), diags),
		"enhanced_tracking_protection":         enhancedTrackingProtectionToState(sent.EnhancedTrackingProtection, got.EnhancedTrackingProtection, childTypes(attrTypes, "enhanced_tracking_protection"), diags),
		"file_system_api":                      actionToState(sent.FileSystemApi, got.FileSystemApi, childTypes(attrTypes, "file_system_api"), diags),
		"flush_browser_data":                   flushBrowserDataToState(sent.FlushBrowserData, got.FlushBrowserData, childTypes(attrTypes, "flush_browser_data"), diags),
		"force_https":                          forceHttpsToState(sent.ForceHttps, got.ForceHttps, childTypes(attrTypes, "force_https"), diags),
		"google_cloud_print":                   actionToState(sent.GoogleCloudPrint, got.GoogleCloudPrint, childTypes(attrTypes, "google_cloud_print"), diags),
		"hardware_backed_keys_protection":      actionToState(sent.HardwareBackedKeysProtection, got.HardwareBackedKeysProtection, childTypes(attrTypes, "hardware_backed_keys_protection"), diags),
		"hide_sensitive_data_from_extensions":  actionToState(sent.HideSensitiveDataFromExtensions, got.HideSensitiveDataFromExtensions, childTypes(attrTypes, "hide_sensitive_data_from_extensions"), diags),
		"internet_explorer_compatibility_mode": internetExplorerCompatibilityModeToState(ctx, sent.InternetExplorerCompatibilityMode, got.InternetExplorerCompatibilityMode, childTypes(attrTypes, "internet_explorer_compatibility_mode"), diags),
		"java_script_running_from_omnibox":     actionToState(sent.JavaScriptRunningFromOmnibox, got.JavaScriptRunningFromOmnibox, childTypes(attrTypes, "java_script_running_from_omnibox"), diags),
		"java_script_v8jit_and_web_assembly":   excludedDomainsToState(sent.JavaScriptV8jitAndWebAssembly, got.JavaScriptV8jitAndWebAssembly, childTypes(attrTypes, "java_script_v8jit_and_web_assembly"), diags),
		"kerberos_delegation_allowlist":        includedDomainsToState(sent.KerberosDelegationAllowlist, got.KerberosDelegationAllowlist, childTypes(attrTypes, "kerberos_delegation_allowlist"), diags),
		"keylogging_protection":                keyloggingProtectionToState(sent.KeyloggingProtection, got.KeyloggingProtection, childTypes(attrTypes, "keylogging_protection"), diags),
		"launching_external_applications":      launchingExternalApplicationsToState(ctx, sent.LaunchingExternalApplications, got.LaunchingExternalApplications, childTypes(attrTypes, "launching_external_applications"), diags),
		"legacy_password_manager":              legacyPasswordManagerToState(sent.LegacyPasswordManager, got.LegacyPasswordManager, childTypes(attrTypes, "legacy_password_manager"), diags),
		"local_fonts":                          actionToState(sent.LocalFonts, got.LocalFonts, childTypes(attrTypes, "local_fonts"), diags),
		"local_network_access_restrictions":    localNetworkAccessRestrictionsToState(sent.LocalNetworkAccessRestrictions, got.LocalNetworkAccessRestrictions, childTypes(attrTypes, "local_network_access_restrictions"), diags),
		"mobile_password_saving":               actionToState(sent.MobilePasswordSaving, got.MobilePasswordSaving, childTypes(attrTypes, "mobile_password_saving"), diags),
		"native_messaging_hosts":               actionToState(sent.NativeMessagingHosts, got.NativeMessagingHosts, childTypes(attrTypes, "native_messaging_hosts"), diags),
		"notifications":                        excludedDomainsToState(sent.Notifications, got.Notifications, childTypes(attrTypes, "notifications"), diags),
		"open_links_in_external_apps":          openLinksInExternalAppsToState(sent.OpenLinksInExternalApps, got.OpenLinksInExternalApps, childTypes(attrTypes, "open_links_in_external_apps"), diags),
		"pages_with_insecure_content":          excludedDomainsToState(sent.PagesWithInsecureContent, got.PagesWithInsecureContent, childTypes(attrTypes, "pages_with_insecure_content"), diags),
		"pages_with_ssl_errors":                actionToState(sent.PagesWithSslErrors, got.PagesWithSslErrors, childTypes(attrTypes, "pages_with_ssl_errors"), diags),
		"password_manager":                     passwordManagerToState(sent.PasswordManager, got.PasswordManager, childTypes(attrTypes, "password_manager"), diags),
		"pdfium":                               actionToState(sent.Pdfium, got.Pdfium, childTypes(attrTypes, "pdfium"), diags),
		"popups":                               excludedDomainsToState(sent.Popups, got.Popups, childTypes(attrTypes, "popups"), diags),
		"post_quantum_key_security":            actionToState(sent.PostQuantumKeySecurity, got.PostQuantumKeySecurity, childTypes(attrTypes, "post_quantum_key_security"), diags),
		"print_preview":                        actionToState(sent.PrintPreview, got.PrintPreview, childTypes(attrTypes, "print_preview"), diags),
		"quic_protocol":                        actionToState(sent.QuicProtocol, got.QuicProtocol, childTypes(attrTypes, "quic_protocol"), diags),
		"remote_debugging":                     actionToState(sent.RemoteDebugging, got.RemoteDebugging, childTypes(attrTypes, "remote_debugging"), diags),
		"remote_host_firewall_traversal":       actionToState(sent.RemoteHostFirewallTraversal, got.RemoteHostFirewallTraversal, childTypes(attrTypes, "remote_host_firewall_traversal"), diags),
		"restrict_extension_host_permissions":  includedDomainsToState(sent.RestrictExtensionHostPermissions, got.RestrictExtensionHostPermissions, childTypes(attrTypes, "restrict_extension_host_permissions"), diags),
		"sensors_api":                          actionToState(sent.SensorsApi, got.SensorsApi, childTypes(attrTypes, "sensors_api"), diags),
		"session_refresh":                      sessionRefreshToState(sent.SessionRefresh, got.SessionRefresh, childTypes(attrTypes, "session_refresh"), diags),
		"strict_origin_isolation":              actionToState(sent.StrictOriginIsolation, got.StrictOriginIsolation, childTypes(attrTypes, "strict_origin_isolation"), diags),
		"third_party_cookies":                  actionToState(sent.ThirdPartyCookies, got.ThirdPartyCookies, childTypes(attrTypes, "third_party_cookies"), diags),
		"trusted_certificate_authorities":      trustedCertificateAuthoritiesToState(ctx, sent.TrustedCertificateAuthorities, got.TrustedCertificateAuthorities, childTypes(attrTypes, "trusted_certificate_authorities"), diags),
		"user_data_directory_protection":       actionToState(sent.UserDataDirectoryProtection, got.UserDataDirectoryProtection, childTypes(attrTypes, "user_data_directory_protection"), diags),
		"web_bluetooth_api":                    actionToState(sent.WebBluetoothApi, got.WebBluetoothApi, childTypes(attrTypes, "web_bluetooth_api"), diags),
		"web_clipboard_api":                    actionToState(sent.WebClipboardApi, got.WebClipboardApi, childTypes(attrTypes, "web_clipboard_api"), diags),
		"web_gl_api":                           actionToState(sent.WebGlApi, got.WebGlApi, childTypes(attrTypes, "web_gl_api"), diags),
		"web_hid_api":                          actionToState(sent.WebHidApi, got.WebHidApi, childTypes(attrTypes, "web_hid_api"), diags),
		"web_rtc":                              excludedDomainsToState(sent.WebRtc, got.WebRtc, childTypes(attrTypes, "web_rtc"), diags),
		"web_serial_api":                       actionToState(sent.WebSerialApi, got.WebSerialApi, childTypes(attrTypes, "web_serial_api"), diags),
		"web_usb_api":                          actionToState(sent.WebUsbApi, got.WebUsbApi, childTypes(attrTypes, "web_usb_api"), diags),
	})
	diags.Append(d...)
	return v
}
