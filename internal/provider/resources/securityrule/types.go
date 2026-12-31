// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"encoding/json"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

// The wire types. Shapes and names come from cloud-apps' ogen types
// (apps/services/device-service/internal/controllers/mtlsopenapi/generated/
// oas_schemas_gen.go); the field set comes from apispec.yml.
//
// Plain Go types only. A framework type here marshals as its internal struct
// and the API rejects it. Pointers are the optional fields, so "not
// configured" stays distinct from "set to the zero value".
//
// Two tags per field. json is the API's name, tfsdk is the schema's: the
// framework matches tfsdk tags against attribute names, so a subtree whose
// field set matches its schema block converts with one types.ObjectValueFrom
// call. The match must be exact both ways.
//
// Unlike access_and_data_rule, one struct serves both directions: nothing in
// this resource reads back in a different shape from the one it accepts.

// Body is the POST/PUT payload.
type Body struct {
	Name        string            `json:"name" tfsdk:"name"`
	Mode        string            `json:"mode" tfsdk:"mode"`
	Description *string           `json:"description,omitempty" tfsdk:"description"`
	Scope       *shared.ScopeBody `json:"scope,omitempty" tfsdk:"scope"`
	Controls    *Controls         `json:"controls,omitempty" tfsdk:"controls"`
}

// Response is the GET body, and the body every write returns, dry run or not.
type Response struct {
	Id          string          `json:"id" tfsdk:"id"`
	Name        string          `json:"name" tfsdk:"name"`
	Mode        string          `json:"mode" tfsdk:"mode"`
	Description *string         `json:"description" tfsdk:"description"`
	Scope       shared.ScopeAPI `json:"scope" tfsdk:"scope"`
	Controls    *Controls       `json:"controls" tfsdk:"controls"`
}

// 62 controls, 33 distinct shapes: AllowBlockControl covers 25 of them and
// EnableDisableControl another 6, so they are shared rather than repeated.

type Controls struct {
	AdvancedBrowserProtection         *EnableDisableControl                     `json:"advancedBrowserProtection,omitempty" tfsdk:"advanced_browser_protection"`
	AllowedOrBlockedExtensions        *AllowedOrBlockedExtensionsControl        `json:"allowedOrBlockedExtensions,omitempty" tfsdk:"allowed_or_blocked_extensions"`
	AllowedPrinters                   *AllowedPrintersControl                   `json:"allowedPrinters,omitempty" tfsdk:"allowed_printers"`
	AuthenticationFactor              *AuthenticationFactorControl              `json:"authenticationFactor,omitempty" tfsdk:"authentication_factor"`
	AuthenticationServerAllowlist     *AuthenticationServerAllowlistControl     `json:"authenticationServerAllowlist,omitempty" tfsdk:"authentication_server_allowlist"`
	AutofillOfCreditCards             *AllowBlockControl                        `json:"autofillOfCreditCards,omitempty" tfsdk:"autofill_of_credit_cards"`
	AutofillOfForms                   *AllowBlockControl                        `json:"autofillOfForms,omitempty" tfsdk:"autofill_of_forms"`
	BasicAuthenticationOverHTTP       *AllowBlockControl                        `json:"basicAuthenticationOverHttp,omitempty" tfsdk:"basic_authentication_over_http"`
	BlockExtensionsByPermissions      *BlockExtensionsByPermissionsControl      `json:"blockExtensionsByPermissions,omitempty" tfsdk:"block_extensions_by_permissions"`
	BrowserHistory                    *BrowserHistoryControl                    `json:"browserHistory,omitempty" tfsdk:"browser_history"`
	BrowserLock                       *BrowserLockControl                       `json:"browserLock,omitempty" tfsdk:"browser_lock"`
	BrowserSelfProtection             *BrowserSelfProtectionControl             `json:"browserSelfProtection,omitempty" tfsdk:"browser_self_protection"`
	Cast                              *AllowBlockControl                        `json:"cast,omitempty" tfsdk:"cast"`
	ConcurrentNumberOfDevices         *ConcurrentNumberOfDevicesControl         `json:"concurrentNumberOfDevices,omitempty" tfsdk:"concurrent_number_of_devices"`
	Cookies                           *CookiesControl                           `json:"cookies,omitempty" tfsdk:"cookies"`
	CookiesProtection                 *EnableDisableControl                     `json:"cookiesProtection,omitempty" tfsdk:"cookies_protection"`
	DeveloperToolsForExtensions       *AllowBlockControl                        `json:"developerToolsForExtensions,omitempty" tfsdk:"developer_tools_for_extensions"`
	DNSOverHTTPS                      *DnsOverHttpsControl                      `json:"dnsOverHttps,omitempty" tfsdk:"dns_over_https"`
	EndProcessViaTaskManager          *AllowBlockControl                        `json:"endProcessViaTaskManager,omitempty" tfsdk:"end_process_via_task_manager"`
	EnhancedTrackingProtection        *EnhancedTrackingProtectionControl        `json:"enhancedTrackingProtection,omitempty" tfsdk:"enhanced_tracking_protection"`
	FileSystemAPI                     *AllowBlockControl                        `json:"fileSystemApi,omitempty" tfsdk:"file_system_api"`
	FlushBrowserData                  *FlushBrowserDataControl                  `json:"flushBrowserData,omitempty" tfsdk:"flush_browser_data"`
	ForceHTTPS                        *ForceHttpsControl                        `json:"forceHttps,omitempty" tfsdk:"force_https"`
	GoogleCloudPrint                  *AllowBlockControl                        `json:"googleCloudPrint,omitempty" tfsdk:"google_cloud_print"`
	HardwareBackedKeysProtection      *EnableDisableControl                     `json:"hardwareBackedKeysProtection,omitempty" tfsdk:"hardware_backed_keys_protection"`
	HideSensitiveDataFromExtensions   *EnableDisableControl                     `json:"hideSensitiveDataFromExtensions,omitempty" tfsdk:"hide_sensitive_data_from_extensions"`
	InternetExplorerCompatibilityMode *InternetExplorerCompatibilityModeControl `json:"internetExplorerCompatibilityMode,omitempty" tfsdk:"internet_explorer_compatibility_mode"`
	JavaScriptRunningFromOmnibox      *AllowBlockControl                        `json:"javaScriptRunningFromOmnibox,omitempty" tfsdk:"java_script_running_from_omnibox"`
	JavaScriptV8JitAndWebAssembly     *JavaScriptV8JitAndWebAssemblyControl     `json:"javaScriptV8JitAndWebAssembly,omitempty" tfsdk:"java_script_v8jit_and_web_assembly"`
	KerberosDelegationAllowlist       *KerberosDelegationAllowlistControl       `json:"kerberosDelegationAllowlist,omitempty" tfsdk:"kerberos_delegation_allowlist"`
	KeyloggingProtection              *KeyloggingProtectionControl              `json:"keyloggingProtection,omitempty" tfsdk:"keylogging_protection"`
	LaunchingExternalApplications     *LaunchingExternalApplicationsControl     `json:"launchingExternalApplications,omitempty" tfsdk:"launching_external_applications"`
	LegacyPasswordManager             *LegacyPasswordManagerControl             `json:"legacyPasswordManager,omitempty" tfsdk:"legacy_password_manager"`
	LocalFonts                        *AllowBlockControl                        `json:"localFonts,omitempty" tfsdk:"local_fonts"`
	LocalNetworkAccessRestrictions    *LocalNetworkAccessRestrictionsControl    `json:"localNetworkAccessRestrictions,omitempty" tfsdk:"local_network_access_restrictions"`
	MobilePasswordSaving              *AllowBlockControl                        `json:"mobilePasswordSaving,omitempty" tfsdk:"mobile_password_saving"`
	NativeMessagingHosts              *NativeMessagingHostsControl              `json:"nativeMessagingHosts,omitempty" tfsdk:"native_messaging_hosts"`
	Notifications                     *NotificationsControl                     `json:"notifications,omitempty" tfsdk:"notifications"`
	OpenLinksInExternalApps           *OpenLinksInExternalAppsControl           `json:"openLinksInExternalApps,omitempty" tfsdk:"open_links_in_external_apps"`
	PagesWithInsecureContent          *PagesWithInsecureContentControl          `json:"pagesWithInsecureContent,omitempty" tfsdk:"pages_with_insecure_content"`
	PagesWithSSLErrors                *AllowBlockControl                        `json:"pagesWithSslErrors,omitempty" tfsdk:"pages_with_ssl_errors"`
	Pdfium                            *AllowBlockControl                        `json:"pdfium,omitempty" tfsdk:"pdfium"`
	Popups                            *PopupsControl                            `json:"popups,omitempty" tfsdk:"popups"`
	PostQuantumKeySecurity            *PostQuantumKeySecurityControl            `json:"postQuantumKeySecurity,omitempty" tfsdk:"post_quantum_key_security"`
	PrintPreview                      *AllowBlockControl                        `json:"printPreview,omitempty" tfsdk:"print_preview"`
	QUICProtocol                      *AllowBlockControl                        `json:"quicProtocol,omitempty" tfsdk:"quic_protocol"`
	RemoteDebugging                   *AllowBlockControl                        `json:"remoteDebugging,omitempty" tfsdk:"remote_debugging"`
	RemoteHostFirewallTraversal       *AllowBlockControl                        `json:"remoteHostFirewallTraversal,omitempty" tfsdk:"remote_host_firewall_traversal"`
	RestrictExtensionHostPermissions  *RestrictExtensionHostPermissionsControl  `json:"restrictExtensionHostPermissions,omitempty" tfsdk:"restrict_extension_host_permissions"`
	SensorsAPI                        *AllowBlockControl                        `json:"sensorsApi,omitempty" tfsdk:"sensors_api"`
	SessionRefresh                    *SessionRefreshControl                    `json:"sessionRefresh,omitempty" tfsdk:"session_refresh"`
	StrictOriginIsolation             *EnableDisableControl                     `json:"strictOriginIsolation,omitempty" tfsdk:"strict_origin_isolation"`
	ThirdPartyCookies                 *AllowBlockControl                        `json:"thirdPartyCookies,omitempty" tfsdk:"third_party_cookies"`
	TrustedCertificateAuthorities     *TrustedCertificateAuthoritiesControl     `json:"trustedCertificateAuthorities,omitempty" tfsdk:"trusted_certificate_authorities"`
	UserDataDirectoryProtection       *EnableDisableControl                     `json:"userDataDirectoryProtection,omitempty" tfsdk:"user_data_directory_protection"`
	WebBluetoothAPI                   *AllowBlockControl                        `json:"webBluetoothApi,omitempty" tfsdk:"web_bluetooth_api"`
	WebClipboardAPI                   *AllowBlockControl                        `json:"webClipboardApi,omitempty" tfsdk:"web_clipboard_api"`
	WebGLAPI                          *AllowBlockControl                        `json:"webGlApi,omitempty" tfsdk:"web_gl_api"`
	WebHIDAPI                         *AllowBlockControl                        `json:"webHidApi,omitempty" tfsdk:"web_hid_api"`
	WebRTC                            *WebRtcControl                            `json:"webRtc,omitempty" tfsdk:"web_rtc"`
	WebSerialAPI                      *AllowBlockControl                        `json:"webSerialApi,omitempty" tfsdk:"web_serial_api"`
	WebUSBAPI                         *AllowBlockControl                        `json:"webUsbApi,omitempty" tfsdk:"web_usb_api"`
}

type EnableDisableControl struct {
	Action string `json:"action" tfsdk:"action"`
}

type AllowedOrBlockedExtensionsControl struct {
	Extensions []AllowedOrBlockedExtensionsExtensions `json:"extensions,omitempty" tfsdk:"extensions"`
	Mode       string                                 `json:"mode" tfsdk:"mode"`
	RiskLevel  *string                                `json:"riskLevel,omitempty" tfsdk:"risk_level"`
}

type AllowedOrBlockedExtensionsExtensions struct {
	ID *string `json:"id,omitempty" tfsdk:"id"`
}

type AllowedPrintersControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	AllowSaveAsPDF  *bool    `json:"allowSaveAsPdf,omitempty" tfsdk:"allow_save_as_pdf"`
	AllowedPrinters []string `json:"allowedPrinters,omitempty" tfsdk:"allowed_printers"`
}

type AuthenticationFactorControl struct {
	IdentityProvider *AuthenticationFactorIdentityProvider `json:"identityProvider,omitempty" tfsdk:"identity_provider"`
	Method           string                                `json:"method" tfsdk:"method"`
	Passkey          *AuthenticationFactorPasskey          `json:"passkey,omitempty" tfsdk:"passkey"`
	PINCode          *AuthenticationFactorPINCode          `json:"pinCode,omitempty" tfsdk:"pin_code"`
}

type AuthenticationFactorIdentityProvider struct {
	AuthProfileID         *string `json:"authProfileId,omitempty" tfsdk:"auth_profile_id"`
	ForceReauthentication *bool   `json:"forceReauthentication,omitempty" tfsdk:"force_reauthentication"`
	Incognito             *bool   `json:"incognito,omitempty" tfsdk:"incognito"`
	ProfileSource         *string `json:"profileSource,omitempty" tfsdk:"profile_source"`
}

type AuthenticationFactorPasskey struct {
	ExternalAuthenticator *bool `json:"externalAuthenticator,omitempty" tfsdk:"external_authenticator"`
	InternalAuthenticator *bool `json:"internalAuthenticator,omitempty" tfsdk:"internal_authenticator"`
}

type AuthenticationFactorPINCode struct {
	MaxFailedAttempts *int64 `json:"maxFailedAttempts,omitempty" tfsdk:"max_failed_attempts"`
	MinLength         *int64 `json:"minLength,omitempty" tfsdk:"min_length"`
}

type AuthenticationServerAllowlistControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	IncludedDomains []string `json:"includedDomains,omitempty" tfsdk:"included_domains"`
}

type AllowBlockControl struct {
	Action string `json:"action" tfsdk:"action"`
}

type BlockExtensionsByPermissionsControl struct {
	Action             string   `json:"action" tfsdk:"action"`
	BlockedPermissions []string `json:"blockedPermissions,omitempty" tfsdk:"blocked_permissions"`
}

type BrowserHistoryControl struct {
	Action string `json:"action" tfsdk:"action"`
}

type BrowserLockControl struct {
	Action             string `json:"action" tfsdk:"action"`
	IdleTimeoutMinutes *int64 `json:"idleTimeoutMinutes,omitempty" tfsdk:"idle_timeout_minutes"`
}

type BrowserSelfProtectionControl struct {
	Action      string  `json:"action" tfsdk:"action"`
	Enforcement *string `json:"enforcement,omitempty" tfsdk:"enforcement"`
}

// The limit_mode values of concurrent_number_of_devices.
const (
	limitModeByDeviceType   = "byDeviceType"
	limitModeByTotalDevices = "byTotalDevices"
)

type ConcurrentNumberOfDevicesControl struct {
	Action            string  `json:"action" tfsdk:"action"`
	LimitMode         *string `json:"limitMode,omitempty" tfsdk:"limit_mode"`
	MaxDesktopDevices *int64  `json:"maxDesktopDevices,omitempty" tfsdk:"max_desktop_devices"`
	MaxMobileDevices  *int64  `json:"maxMobileDevices,omitempty" tfsdk:"max_mobile_devices"`
	MaxTotalDevices   *int64  `json:"maxTotalDevices,omitempty" tfsdk:"max_total_devices"`
}

// MarshalJSON sends an unset per-type limit as null under byDeviceType: the API requires both
// keys there, and null means no limit for that device type.
func (c ConcurrentNumberOfDevicesControl) MarshalJSON() ([]byte, error) {
	type plain ConcurrentNumberOfDevicesControl
	if c.LimitMode == nil || *c.LimitMode != limitModeByDeviceType {
		return json.Marshal(plain(c))
	}
	return json.Marshal(struct {
		Action            string  `json:"action"`
		LimitMode         *string `json:"limitMode"`
		MaxDesktopDevices *int64  `json:"maxDesktopDevices"`
		MaxMobileDevices  *int64  `json:"maxMobileDevices"`
		MaxTotalDevices   *int64  `json:"maxTotalDevices,omitempty"`
	}{c.Action, c.LimitMode, c.MaxDesktopDevices, c.MaxMobileDevices, c.MaxTotalDevices})
}

type CookiesControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty" tfsdk:"excluded_domains"`
	IncludedDomains []string `json:"includedDomains,omitempty" tfsdk:"included_domains"`
}

type DnsOverHttpsControl struct {
	Action      string  `json:"action" tfsdk:"action"`
	FailureMode *string `json:"failureMode,omitempty" tfsdk:"failure_mode"`
	ResolverURL *string `json:"resolverUrl,omitempty" tfsdk:"resolver_url"`
}

type EnhancedTrackingProtectionControl struct {
	Action         string   `json:"action" tfsdk:"action"`
	ExcludeDomains []string `json:"excludeDomains,omitempty" tfsdk:"exclude_domains"`
}

type FlushBrowserDataControl struct {
	Action        string   `json:"action" tfsdk:"action"`
	DataTypes     []string `json:"dataTypes,omitempty" tfsdk:"data_types"`
	IntervalHours *int64   `json:"intervalHours,omitempty" tfsdk:"interval_hours"`
	Trigger       *string  `json:"trigger,omitempty" tfsdk:"trigger"`
}

type ForceHttpsControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty" tfsdk:"excluded_domains"`
	BlockBypass     *bool    `json:"blockBypass,omitempty" tfsdk:"block_bypass"`
}

type InternetExplorerCompatibilityModeControl struct {
	Sites []InternetExplorerCompatibilityModeSites `json:"sites" tfsdk:"sites"`
}

type InternetExplorerCompatibilityModeSites struct {
	DocumentMode *string `json:"documentMode,omitempty" tfsdk:"document_mode"`
	URL          string  `json:"url" tfsdk:"url"`
}

type JavaScriptV8JitAndWebAssemblyControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty" tfsdk:"excluded_domains"`
}

type KerberosDelegationAllowlistControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	IncludedDomains []string `json:"includedDomains,omitempty" tfsdk:"included_domains"`
}

type KeyloggingProtectionControl struct {
	Action string `json:"action" tfsdk:"action"`
}

type LaunchingExternalApplicationsControl struct {
	Action     string                                    `json:"action" tfsdk:"action"`
	Exceptions []LaunchingExternalApplicationsExceptions `json:"exceptions,omitempty" tfsdk:"exceptions"`
}

type LaunchingExternalApplicationsExceptions struct {
	Action          *string  `json:"action,omitempty" tfsdk:"action"`
	Name            *string  `json:"name,omitempty" tfsdk:"name"`
	ProtocolSchemes []string `json:"protocolSchemes,omitempty" tfsdk:"protocol_schemes"`
}

type LegacyPasswordManagerControl struct {
	Action                    string `json:"action" tfsdk:"action"`
	DisablePasswordExport     *bool  `json:"disablePasswordExport,omitempty" tfsdk:"disable_password_export"`
	MfaPromptFrequencyMinutes *int64 `json:"mfaPromptFrequencyMinutes,omitempty" tfsdk:"mfa_prompt_frequency_minutes"`
	MfaRequired               *bool  `json:"mfaRequired,omitempty" tfsdk:"mfa_required"`
}

type LocalNetworkAccessRestrictionsControl struct {
	Action    string   `json:"action" tfsdk:"action"`
	AllowList []string `json:"allowList,omitempty" tfsdk:"allow_list"`
	BlockList []string `json:"blockList,omitempty" tfsdk:"block_list"`
}

type NativeMessagingHostsControl struct {
	Action string `json:"action" tfsdk:"action"`
}

type NotificationsControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty" tfsdk:"excluded_domains"`
}

type OpenLinksInExternalAppsControl struct {
	Action      string   `json:"action" tfsdk:"action"`
	AllowedApps []string `json:"allowedApps,omitempty" tfsdk:"allowed_apps"`
}

type PagesWithInsecureContentControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty" tfsdk:"excluded_domains"`
}

type PopupsControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty" tfsdk:"excluded_domains"`
}

type PostQuantumKeySecurityControl struct {
	Action string `json:"action" tfsdk:"action"`
}

type RestrictExtensionHostPermissionsControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	IncludedDomains []string `json:"includedDomains,omitempty" tfsdk:"included_domains"`
}

type SessionRefreshControl struct {
	Action             string  `json:"action" tfsdk:"action"`
	MaxSessionDuration *string `json:"maxSessionDuration,omitempty" tfsdk:"max_session_duration"`
	OnBrowserClosed    *bool   `json:"onBrowserClosed,omitempty" tfsdk:"on_browser_closed"`
	InactivityTimeout  *string `json:"inactivityTimeout,omitempty" tfsdk:"inactivity_timeout"`
}

type TrustedCertificateAuthoritiesControl struct {
	AdditionalCertificates []TrustedCertificateAuthoritiesAdditionalCertificates `json:"additionalCertificates,omitempty" tfsdk:"additional_certificates"`
	Mode                   *string                                               `json:"mode,omitempty" tfsdk:"mode"`
}

type TrustedCertificateAuthoritiesAdditionalCertificates struct {
	Content *string `json:"content,omitempty" tfsdk:"content"`
	Name    *string `json:"name,omitempty" tfsdk:"name"`
}

type WebRtcControl struct {
	Action          string   `json:"action" tfsdk:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty" tfsdk:"excluded_domains"`
}
