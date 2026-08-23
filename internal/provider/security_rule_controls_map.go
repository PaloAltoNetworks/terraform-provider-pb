// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"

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
func controlsToState(ctx context.Context, sent, got *controlsBody, diags *diag.Diagnostics) gen.ControlsValue {
	if sent == nil && got == nil {
		return gen.NewControlsValueNull()
	}
	if sent == nil {
		sent = &controlsBody{}
	}
	if got == nil {
		got = &controlsBody{}
	}
	v, d := gen.NewControlsValue(gen.ControlsValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"advanced_browser_protection":          actionToState(sent.AdvancedBrowserProtection, got.AdvancedBrowserProtection, gen.AdvancedBrowserProtectionValue{}.AttributeTypes(ctx), diags),
		"allowed_or_blocked_extensions":        allowedOrBlockedExtensionsToState(ctx, sent.AllowedOrBlockedExtensions, got.AllowedOrBlockedExtensions, gen.AllowedOrBlockedExtensionsValue{}.AttributeTypes(ctx), diags),
		"allowed_printers":                     allowedPrintersToState(sent.AllowedPrinters, got.AllowedPrinters, gen.AllowedPrintersValue{}.AttributeTypes(ctx), diags),
		"authentication_factor":                authenticationFactorToState(ctx, sent.AuthenticationFactor, got.AuthenticationFactor, gen.AuthenticationFactorValue{}.AttributeTypes(ctx), diags),
		"authentication_server_allowlist":      includedDomainsToState(sent.AuthenticationServerAllowlist, got.AuthenticationServerAllowlist, gen.AuthenticationServerAllowlistValue{}.AttributeTypes(ctx), diags),
		"autofill_of_credit_cards":             actionToState(sent.AutofillOfCreditCards, got.AutofillOfCreditCards, gen.AutofillOfCreditCardsValue{}.AttributeTypes(ctx), diags),
		"autofill_of_forms":                    actionToState(sent.AutofillOfForms, got.AutofillOfForms, gen.AutofillOfFormsValue{}.AttributeTypes(ctx), diags),
		"basic_authentication_over_http":       actionToState(sent.BasicAuthenticationOverHttp, got.BasicAuthenticationOverHttp, gen.BasicAuthenticationOverHttpValue{}.AttributeTypes(ctx), diags),
		"block_extensions_by_permissions":      blockExtensionsByPermissionsToState(sent.BlockExtensionsByPermissions, got.BlockExtensionsByPermissions, gen.BlockExtensionsByPermissionsValue{}.AttributeTypes(ctx), diags),
		"browser_history":                      actionToState(sent.BrowserHistory, got.BrowserHistory, gen.BrowserHistoryValue{}.AttributeTypes(ctx), diags),
		"browser_lock":                         browserLockToState(sent.BrowserLock, got.BrowserLock, gen.BrowserLockValue{}.AttributeTypes(ctx), diags),
		"browser_self_protection":              browserSelfProtectionToState(sent.BrowserSelfProtection, got.BrowserSelfProtection, gen.BrowserSelfProtectionValue{}.AttributeTypes(ctx), diags),
		"cast":                                 actionToState(sent.Cast, got.Cast, gen.CastValue{}.AttributeTypes(ctx), diags),
		"concurrent_number_of_devices":         concurrentNumberOfDevicesToState(sent.ConcurrentNumberOfDevices, got.ConcurrentNumberOfDevices, gen.ConcurrentNumberOfDevicesValue{}.AttributeTypes(ctx), diags),
		"cookies":                              cookiesToState(sent.Cookies, got.Cookies, gen.CookiesValue{}.AttributeTypes(ctx), diags),
		"cookies_protection":                   actionToState(sent.CookiesProtection, got.CookiesProtection, gen.CookiesProtectionValue{}.AttributeTypes(ctx), diags),
		"developer_tools_for_extensions":       actionToState(sent.DeveloperToolsForExtensions, got.DeveloperToolsForExtensions, gen.DeveloperToolsForExtensionsValue{}.AttributeTypes(ctx), diags),
		"dns_over_https":                       dnsOverHttpsToState(sent.DnsOverHttps, got.DnsOverHttps, gen.DnsOverHttpsValue{}.AttributeTypes(ctx), diags),
		"end_process_via_task_manager":         actionToState(sent.EndProcessViaTaskManager, got.EndProcessViaTaskManager, gen.EndProcessViaTaskManagerValue{}.AttributeTypes(ctx), diags),
		"enhanced_tracking_protection":         enhancedTrackingProtectionToState(sent.EnhancedTrackingProtection, got.EnhancedTrackingProtection, gen.EnhancedTrackingProtectionValue{}.AttributeTypes(ctx), diags),
		"file_system_api":                      actionToState(sent.FileSystemApi, got.FileSystemApi, gen.FileSystemApiValue{}.AttributeTypes(ctx), diags),
		"flush_browser_data":                   flushBrowserDataToState(sent.FlushBrowserData, got.FlushBrowserData, gen.FlushBrowserDataValue{}.AttributeTypes(ctx), diags),
		"force_https":                          forceHttpsToState(sent.ForceHttps, got.ForceHttps, gen.ForceHttpsValue{}.AttributeTypes(ctx), diags),
		"google_cloud_print":                   actionToState(sent.GoogleCloudPrint, got.GoogleCloudPrint, gen.GoogleCloudPrintValue{}.AttributeTypes(ctx), diags),
		"hardware_backed_keys_protection":      actionToState(sent.HardwareBackedKeysProtection, got.HardwareBackedKeysProtection, gen.HardwareBackedKeysProtectionValue{}.AttributeTypes(ctx), diags),
		"hide_sensitive_data_from_extensions":  actionToState(sent.HideSensitiveDataFromExtensions, got.HideSensitiveDataFromExtensions, gen.HideSensitiveDataFromExtensionsValue{}.AttributeTypes(ctx), diags),
		"internet_explorer_compatibility_mode": internetExplorerCompatibilityModeToState(ctx, sent.InternetExplorerCompatibilityMode, got.InternetExplorerCompatibilityMode, gen.InternetExplorerCompatibilityModeValue{}.AttributeTypes(ctx), diags),
		"java_script_running_from_omnibox":     actionToState(sent.JavaScriptRunningFromOmnibox, got.JavaScriptRunningFromOmnibox, gen.JavaScriptRunningFromOmniboxValue{}.AttributeTypes(ctx), diags),
		"java_script_v8jit_and_web_assembly":   excludedDomainsToState(sent.JavaScriptV8jitAndWebAssembly, got.JavaScriptV8jitAndWebAssembly, gen.JavaScriptV8jitAndWebAssemblyValue{}.AttributeTypes(ctx), diags),
		"kerberos_delegation_allowlist":        includedDomainsToState(sent.KerberosDelegationAllowlist, got.KerberosDelegationAllowlist, gen.KerberosDelegationAllowlistValue{}.AttributeTypes(ctx), diags),
		"keylogging_protection":                keyloggingProtectionToState(sent.KeyloggingProtection, got.KeyloggingProtection, gen.KeyloggingProtectionValue{}.AttributeTypes(ctx), diags),
		"launching_external_applications":      launchingExternalApplicationsToState(ctx, sent.LaunchingExternalApplications, got.LaunchingExternalApplications, gen.LaunchingExternalApplicationsValue{}.AttributeTypes(ctx), diags),
		"legacy_password_manager":              legacyPasswordManagerToState(sent.LegacyPasswordManager, got.LegacyPasswordManager, gen.LegacyPasswordManagerValue{}.AttributeTypes(ctx), diags),
		"local_fonts":                          actionToState(sent.LocalFonts, got.LocalFonts, gen.LocalFontsValue{}.AttributeTypes(ctx), diags),
		"local_network_access_restrictions":    localNetworkAccessRestrictionsToState(sent.LocalNetworkAccessRestrictions, got.LocalNetworkAccessRestrictions, gen.LocalNetworkAccessRestrictionsValue{}.AttributeTypes(ctx), diags),
		"mobile_password_saving":               actionToState(sent.MobilePasswordSaving, got.MobilePasswordSaving, gen.MobilePasswordSavingValue{}.AttributeTypes(ctx), diags),
		"native_messaging_hosts":               actionToState(sent.NativeMessagingHosts, got.NativeMessagingHosts, gen.NativeMessagingHostsValue{}.AttributeTypes(ctx), diags),
		"notifications":                        excludedDomainsToState(sent.Notifications, got.Notifications, gen.NotificationsValue{}.AttributeTypes(ctx), diags),
		"open_links_in_external_apps":          openLinksInExternalAppsToState(sent.OpenLinksInExternalApps, got.OpenLinksInExternalApps, gen.OpenLinksInExternalAppsValue{}.AttributeTypes(ctx), diags),
		"pages_with_insecure_content":          excludedDomainsToState(sent.PagesWithInsecureContent, got.PagesWithInsecureContent, gen.PagesWithInsecureContentValue{}.AttributeTypes(ctx), diags),
		"pages_with_ssl_errors":                actionToState(sent.PagesWithSslErrors, got.PagesWithSslErrors, gen.PagesWithSslErrorsValue{}.AttributeTypes(ctx), diags),
		"password_manager":                     passwordManagerToState(sent.PasswordManager, got.PasswordManager, gen.PasswordManagerValue{}.AttributeTypes(ctx), diags),
		"pdfium":                               actionToState(sent.Pdfium, got.Pdfium, gen.PdfiumValue{}.AttributeTypes(ctx), diags),
		"popups":                               excludedDomainsToState(sent.Popups, got.Popups, gen.PopupsValue{}.AttributeTypes(ctx), diags),
		"post_quantum_key_security":            actionToState(sent.PostQuantumKeySecurity, got.PostQuantumKeySecurity, gen.PostQuantumKeySecurityValue{}.AttributeTypes(ctx), diags),
		"print_preview":                        actionToState(sent.PrintPreview, got.PrintPreview, gen.PrintPreviewValue{}.AttributeTypes(ctx), diags),
		"quic_protocol":                        actionToState(sent.QuicProtocol, got.QuicProtocol, gen.QuicProtocolValue{}.AttributeTypes(ctx), diags),
		"remote_debugging":                     actionToState(sent.RemoteDebugging, got.RemoteDebugging, gen.RemoteDebuggingValue{}.AttributeTypes(ctx), diags),
		"remote_host_firewall_traversal":       actionToState(sent.RemoteHostFirewallTraversal, got.RemoteHostFirewallTraversal, gen.RemoteHostFirewallTraversalValue{}.AttributeTypes(ctx), diags),
		"restrict_extension_host_permissions":  includedDomainsToState(sent.RestrictExtensionHostPermissions, got.RestrictExtensionHostPermissions, gen.RestrictExtensionHostPermissionsValue{}.AttributeTypes(ctx), diags),
		"sensors_api":                          actionToState(sent.SensorsApi, got.SensorsApi, gen.SensorsApiValue{}.AttributeTypes(ctx), diags),
		"session_refresh":                      sessionRefreshToState(sent.SessionRefresh, got.SessionRefresh, gen.SessionRefreshValue{}.AttributeTypes(ctx), diags),
		"strict_origin_isolation":              actionToState(sent.StrictOriginIsolation, got.StrictOriginIsolation, gen.StrictOriginIsolationValue{}.AttributeTypes(ctx), diags),
		"third_party_cookies":                  actionToState(sent.ThirdPartyCookies, got.ThirdPartyCookies, gen.ThirdPartyCookiesValue{}.AttributeTypes(ctx), diags),
		"trusted_certificate_authorities":      trustedCertificateAuthoritiesToState(ctx, sent.TrustedCertificateAuthorities, got.TrustedCertificateAuthorities, gen.TrustedCertificateAuthoritiesValue{}.AttributeTypes(ctx), diags),
		"user_data_directory_protection":       actionToState(sent.UserDataDirectoryProtection, got.UserDataDirectoryProtection, gen.UserDataDirectoryProtectionValue{}.AttributeTypes(ctx), diags),
		"web_bluetooth_api":                    actionToState(sent.WebBluetoothApi, got.WebBluetoothApi, gen.WebBluetoothApiValue{}.AttributeTypes(ctx), diags),
		"web_clipboard_api":                    actionToState(sent.WebClipboardApi, got.WebClipboardApi, gen.WebClipboardApiValue{}.AttributeTypes(ctx), diags),
		"web_gl_api":                           actionToState(sent.WebGlApi, got.WebGlApi, gen.WebGlApiValue{}.AttributeTypes(ctx), diags),
		"web_hid_api":                          actionToState(sent.WebHidApi, got.WebHidApi, gen.WebHidApiValue{}.AttributeTypes(ctx), diags),
		"web_rtc":                              excludedDomainsToState(sent.WebRtc, got.WebRtc, gen.WebRtcValue{}.AttributeTypes(ctx), diags),
		"web_serial_api":                       actionToState(sent.WebSerialApi, got.WebSerialApi, gen.WebSerialApiValue{}.AttributeTypes(ctx), diags),
		"web_usb_api":                          actionToState(sent.WebUsbApi, got.WebUsbApi, gen.WebUsbApiValue{}.AttributeTypes(ctx), diags),
	})
	diags.Append(d...)
	return v
}
