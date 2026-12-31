// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"bytes"
	"encoding/json"
	"fmt"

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
// One struct serves both directions. CustomizationControls is the same schema
// on read and on write, so unlike access_and_data_rule nothing here reads back
// in a different shape from the one it accepts.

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

// 42 controls, 30 distinct shapes. ActionControl covers eleven of them, and
// ColorControl and PreferencesControl two each; the rest are their own.
//
// customHttpHeader and userAgent are absent on purpose — both are in the spec
// and both reject every write with "this control has migrated to Access &
// Data Controls", so generator_config.yml ignores them.
type Controls struct {
	AdminMessages                       *AdminMessagesControl                       `json:"adminMessages,omitempty" tfsdk:"admin_messages"`
	AutoLaunchExternalApplications      *AutoLaunchExternalApplicationsControl      `json:"autoLaunchExternalApplications,omitempty" tfsdk:"auto_launch_external_applications"`
	AutomaticClientCertificateSelection *AutomaticClientCertificateSelectionControl `json:"automaticClientCertificateSelection,omitempty" tfsdk:"automatic_client_certificate_selection"`
	BackgroundImage                     *BackgroundImageControl                     `json:"backgroundImage,omitempty" tfsdk:"background_image"`
	BrandColor                          *ColorControl                               `json:"brandColor,omitempty" tfsdk:"brand_color"`
	BrowserIcon                         *BrowserIconControl                         `json:"browserIcon,omitempty" tfsdk:"browser_icon"`
	CompanyLogo                         *CompanyLogoControl                         `json:"companyLogo,omitempty" tfsdk:"company_logo"`
	CompanyName                         *CompanyNameControl                         `json:"companyName,omitempty" tfsdk:"company_name"`
	CustomBrowserPreferences            *PreferencesControl                         `json:"customBrowserPreferences,omitempty" tfsdk:"custom_browser_preferences"`
	CustomNotice                        *CustomNoticeControl                        `json:"customNotice,omitempty" tfsdk:"custom_notice"`
	CustomProfilePreferences            *PreferencesControl                         `json:"customProfilePreferences,omitempty" tfsdk:"custom_profile_preferences"`
	CustomTexts                         *CustomTextsControl                         `json:"customTexts,omitempty" tfsdk:"custom_texts"`
	DefaultSearchProvider               *DefaultSearchProviderControl               `json:"defaultSearchProvider,omitempty" tfsdk:"default_search_provider"`
	DeploymentUpgrade                   *DeploymentUpgradeControl                   `json:"deploymentUpgrade,omitempty" tfsdk:"deployment_upgrade"`
	DesktopSharing                      *ActionControl                              `json:"desktopSharing,omitempty" tfsdk:"desktop_sharing"`
	EnterpriseBrowserPolicies           *EnterpriseBrowserPoliciesControl           `json:"enterpriseBrowserPolicies,omitempty" tfsdk:"enterprise_browser_policies"`
	Eula                                *EulaControl                                `json:"eula,omitempty" tfsdk:"eula"`
	ExtensionForceInstall               *ExtensionForceInstallControl               `json:"extensionForceInstall,omitempty" tfsdk:"extension_force_install"`
	HistoryCollection                   *ActionControl                              `json:"historyCollection,omitempty" tfsdk:"history_collection"`
	HomePage                            *HomePageControl                            `json:"homePage,omitempty" tfsdk:"home_page"`
	IdentityProviderSyncedShortcuts     *IdentityProviderSyncedShortcutsControl     `json:"identityProviderSyncedShortcuts,omitempty" tfsdk:"identity_provider_synced_shortcuts"`
	Incognito                           *ActionControl                              `json:"incognito,omitempty" tfsdk:"incognito"`
	InternalNetworkDetection            *InternalNetworkDetectionControl            `json:"internalNetworkDetection,omitempty" tfsdk:"internal_network_detection"`
	ManagedShortcuts                    *ManagedShortcutsControl                    `json:"managedShortcuts,omitempty" tfsdk:"managed_shortcuts"`
	MicrosoftAutoSso                    *ActionControl                              `json:"microsoftAutoSso,omitempty" tfsdk:"microsoft_auto_sso"`
	NetworkErrorPopover                 *ActionControl                              `json:"networkErrorPopover,omitempty" tfsdk:"network_error_popover"`
	NewTabPage                          *NewTabPageControl                          `json:"newTabPage,omitempty" tfsdk:"new_tab_page"`
	OnBrowserStartup                    *OnBrowserStartupControl                    `json:"onBrowserStartup,omitempty" tfsdk:"on_browser_startup"`
	OnboardingWizard                    *OnboardingWizardControl                    `json:"onboardingWizard,omitempty" tfsdk:"onboarding_wizard"`
	PageTranslationGoogleTranslate      *ActionControl                              `json:"pageTranslationGoogleTranslate,omitempty" tfsdk:"page_translation_google_translate"`
	PrismaBrowserDesktopExtender        *ActionControl                              `json:"prismaBrowserDesktopExtender,omitempty" tfsdk:"prisma_browser_desktop_extender"`
	ProfileSync                         *ProfileSyncControl                         `json:"profileSync,omitempty" tfsdk:"profile_sync"`
	ProxyAutoConfigurationPacFile       *ProxyAutoConfigurationPacFileControl       `json:"proxyAutoConfigurationPacFile,omitempty" tfsdk:"proxy_auto_configuration_pac_file"`
	RealUserMonitoring                  *ActionControl                              `json:"realUserMonitoring,omitempty" tfsdk:"real_user_monitoring"`
	RequestDesktopMobileSite            *RequestDesktopMobileSiteControl            `json:"requestDesktopMobileSite,omitempty" tfsdk:"request_desktop_mobile_site"`
	SearchEngineContentFiltering        *SearchEngineContentFilteringControl        `json:"searchEngineContentFiltering,omitempty" tfsdk:"search_engine_content_filtering"`
	SearchSuggestions                   *ActionControl                              `json:"searchSuggestions,omitempty" tfsdk:"search_suggestions"`
	Sidebar                             *SidebarControl                             `json:"sidebar,omitempty" tfsdk:"sidebar"`
	SuggestDefaultBrowser               *ActionControl                              `json:"suggestDefaultBrowser,omitempty" tfsdk:"suggest_default_browser"`
	ThemeColor                          *ColorControl                               `json:"themeColor,omitempty" tfsdk:"theme_color"`
	TrafficFlow                         *ActionControl                              `json:"trafficFlow,omitempty" tfsdk:"traffic_flow"`
	WebAppForceList                     *WebAppForceListControl                     `json:"webAppForceList,omitempty" tfsdk:"web_app_force_list"`
}

// --- shared shapes --------------------------------------------------------

// ActionControl is every control whose only attribute is the discriminator.
// The enum differs between them — allow/block, enable/disable, and several
// one-off sets — but the schema enforces that, so one Go shape serves all ten.
type ActionControl struct {
	Action string `json:"action" tfsdk:"action"`
}

// ColorControl covers brand_color and theme_color.
type ColorControl struct {
	Color *string `json:"color,omitempty" tfsdk:"color"`
	Mode  string  `json:"mode" tfsdk:"mode"`
}

// PreferencesControl covers custom_browser_preferences and
// custom_profile_preferences.
type PreferencesControl struct {
	Mode        string  `json:"mode" tfsdk:"mode"`
	Preferences *string `json:"preferences,omitempty" tfsdk:"preferences"`
}

// --- one control each -----------------------------------------------------

type AdminMessagesControl struct {
	Messages []AdminMessagesMessage `json:"messages,omitempty" tfsdk:"messages"`
	Mode     string                 `json:"mode" tfsdk:"mode"`
}

type AdminMessagesMessage struct {
	Description      string  `json:"description" tfsdk:"description"`
	ExternalLink     *string `json:"externalLink,omitempty" tfsdk:"external_link"`
	ExternalLinkName *string `json:"externalLinkName,omitempty" tfsdk:"external_link_name"`
	Title            string  `json:"title" tfsdk:"title"`
	PushMessage      *bool   `json:"pushMessage,omitempty" tfsdk:"push_message"`
}

type AutoLaunchExternalApplicationsControl struct {
	Action string                              `json:"action" tfsdk:"action"`
	Rules  []AutoLaunchExternalApplicationRule `json:"rules,omitempty" tfsdk:"rules"`
}

type AutoLaunchExternalApplicationRule struct {
	AllowedOrigins []string `json:"allowedOrigins,omitempty" tfsdk:"allowed_origins"`
	Protocol       string   `json:"protocol" tfsdk:"protocol"`
}

type AutomaticClientCertificateSelectionControl struct {
	Action string                                    `json:"action" tfsdk:"action"`
	Rules  []AutomaticClientCertificateSelectionRule `json:"rules,omitempty" tfsdk:"rules"`
}

type AutomaticClientCertificateSelectionRule struct {
	Filter      *CertificateFilter `json:"filter,omitempty" tfsdk:"filter"`
	UrlPatterns []string           `json:"urlPatterns,omitempty" tfsdk:"url_patterns"`
}

type CertificateFilter struct {
	Issuer  *CertificateName `json:"issuer,omitempty" tfsdk:"issuer"`
	Subject *CertificateName `json:"subject,omitempty" tfsdk:"subject"`
}

// Issuer and subject are the same four fields.
type CertificateName struct {
	CommonName         *string `json:"commonName,omitempty" tfsdk:"common_name"`
	Location           *string `json:"location,omitempty" tfsdk:"location"`
	Organization       *string `json:"organization,omitempty" tfsdk:"organization"`
	OrganizationalUnit *string `json:"organizationalUnit,omitempty" tfsdk:"organizational_unit"`
}

type BackgroundImageControl struct {
	BackgroundColor            *string `json:"backgroundColor,omitempty" tfsdk:"background_color"`
	BackgroundImageFilterColor *string `json:"backgroundImageFilterColor,omitempty" tfsdk:"background_image_filter_color"`
	BackgroundImageFilterMode  *string `json:"backgroundImageFilterMode,omitempty" tfsdk:"background_image_filter_mode"`
	// An enum of quoted decimals ("0", "0.05", …), so a string on the wire.
	BackgroundImageFilterOpacity *string `json:"backgroundImageFilterOpacity,omitempty" tfsdk:"background_image_filter_opacity"`
	BackgroundImageId            *string `json:"backgroundImageId,omitempty" tfsdk:"background_image_id"`
	InvertLogoColor              *bool   `json:"invertLogoColor,omitempty" tfsdk:"invert_logo_color"`
	Mode                         string  `json:"mode" tfsdk:"mode"`
	PageMode                     *string `json:"pageMode,omitempty" tfsdk:"page_mode"`
}

type BrowserIconControl struct {
	BrowserIconId *string `json:"browserIconId,omitempty" tfsdk:"browser_icon_id"`
	Mode          string  `json:"mode" tfsdk:"mode"`
}

type CompanyLogoControl struct {
	CompanyLogoId *string       `json:"companyLogoId,omitempty" tfsdk:"company_logo_id"`
	Mode          string        `json:"mode" tfsdk:"mode"`
	DarkModeLogo  *DarkModeLogo `json:"darkModeLogo,omitempty" tfsdk:"dark_mode_logo"`
}

type DarkModeLogo struct {
	Mode          string  `json:"mode" tfsdk:"mode"`
	CompanyLogoId *string `json:"companyLogoId,omitempty" tfsdk:"company_logo_id"`
}

type CompanyNameControl struct {
	Mode string  `json:"mode" tfsdk:"mode"`
	Name *string `json:"name,omitempty" tfsdk:"name"`
}

type CustomNoticeControl struct {
	Action      string  `json:"action" tfsdk:"action"`
	Description *string `json:"description,omitempty" tfsdk:"description"`
	Frequency   *string `json:"frequency,omitempty" tfsdk:"frequency"`
	Title       *string `json:"title,omitempty" tfsdk:"title"`
}

type CustomTextsControl struct {
	Mode      string               `json:"mode" tfsdk:"mode"`
	Overrides []CustomTextOverride `json:"overrides,omitempty" tfsdk:"overrides"`
}

type CustomTextOverride struct {
	Description *string         `json:"description,omitempty" tfsdk:"description"`
	Link        *CustomTextLink `json:"link,omitempty" tfsdk:"link"`
	Title       *string         `json:"title,omitempty" tfsdk:"title"`
	Trigger     string          `json:"trigger" tfsdk:"trigger"`
}

type CustomTextLink struct {
	Label string `json:"label" tfsdk:"label"`
	Url   string `json:"url" tfsdk:"url"`
}

type DefaultSearchProviderControl struct {
	Action       string  `json:"action" tfsdk:"action"`
	Provider     *string `json:"provider,omitempty" tfsdk:"provider"`
	ProviderName *string `json:"providerName,omitempty" tfsdk:"provider_name"`
	Recommended  *bool   `json:"recommended,omitempty" tfsdk:"recommended"`
	SearchUrl    *string `json:"searchUrl,omitempty" tfsdk:"search_url"`
}

// The delay-day fields are int enums on the wire: only
// {0,1,2,3,5,7,14,21,28} are accepted, which the schema enforces.
type DeploymentUpgradeControl struct {
	ExpediteCriticalSecurityUpdates *bool                     `json:"expediteCriticalSecurityUpdates,omitempty" tfsdk:"expedite_critical_security_updates"`
	ForceRollback                   *DeploymentForceRollback  `json:"forceRollback,omitempty" tfsdk:"force_rollback"`
	GracePeriodHours                *int64                    `json:"gracePeriodHours,omitempty" tfsdk:"grace_period_hours"`
	MajorReleaseDelayDays           *int64                    `json:"majorReleaseDelayDays,omitempty" tfsdk:"major_release_delay_days"`
	Mode                            string                    `json:"mode" tfsdk:"mode"`
	PatchDelayDays                  *int64                    `json:"patchDelayDays,omitempty" tfsdk:"patch_delay_days"`
	PinnedVersions                  *DeploymentPinnedVersions `json:"pinnedVersions,omitempty" tfsdk:"pinned_versions"`
	VersionUpdateDelayDays          *int64                    `json:"versionUpdateDelayDays,omitempty" tfsdk:"version_update_delay_days"`
}

type DeploymentForceRollback struct {
	Mac     *bool `json:"mac,omitempty" tfsdk:"mac"`
	Windows *bool `json:"windows,omitempty" tfsdk:"windows"`
}

type DeploymentPinnedVersions struct {
	Mac     string `json:"mac" tfsdk:"mac"`
	Windows string `json:"windows" tfsdk:"windows"`
}

type EnterpriseBrowserPoliciesControl struct {
	Mode     string                    `json:"mode" tfsdk:"mode"`
	Policies []EnterpriseBrowserPolicy `json:"policies,omitempty" tfsdk:"policies"`
}

type EnterpriseBrowserPolicy struct {
	Policy string      `json:"policy" tfsdk:"policy"`
	Value  PolicyValue `json:"value" tfsdk:"value"`
}

// PolicyValue is arbitrary JSON on the wire but a jsonencode()d string in the
// schema. A plain string would be quoted on the way out and fail to decode a
// boolean or array on the way back.
type PolicyValue string

func (v PolicyValue) MarshalJSON() ([]byte, error) {
	if !json.Valid([]byte(v)) {
		return nil, fmt.Errorf("policy value %q is not valid JSON", string(v))
	}
	return []byte(v), nil
}

// Compacted, so it matches what jsonencode produces.
func (v *PolicyValue) UnmarshalJSON(b []byte) error {
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		return err
	}
	*v = PolicyValue(buf.String())
	return nil
}

type ExtensionForceInstallControl struct {
	Extensions []ForcedExtension `json:"extensions" tfsdk:"extensions"`
}

type ForcedExtension struct {
	CustomConfiguration *string `json:"customConfiguration,omitempty" tfsdk:"custom_configuration"`
	Id                  string  `json:"id" tfsdk:"id"`
	InstallInIncognito  *bool   `json:"installInIncognito,omitempty" tfsdk:"install_in_incognito"`
	Pinned              *bool   `json:"pinned,omitempty" tfsdk:"pinned"`
	Source              string  `json:"source" tfsdk:"source"`
	SourceUrl           *string `json:"sourceUrl,omitempty" tfsdk:"source_url"`
}

type HomePageControl struct {
	CustomUrl          *string `json:"customUrl,omitempty" tfsdk:"custom_url"`
	Mode               string  `json:"mode" tfsdk:"mode"`
	Recommended        *bool   `json:"recommended,omitempty" tfsdk:"recommended"`
	ShowHomePageButton *bool   `json:"showHomePageButton,omitempty" tfsdk:"show_home_page_button"`
}

type IdentityProviderSyncedShortcutsControl struct {
	Action            string  `json:"action" tfsdk:"action"`
	IdpAppsProviderId *string `json:"idpAppsProviderId,omitempty" tfsdk:"idp_apps_provider_id"`
	IdpProvider       *string `json:"idpProvider,omitempty" tfsdk:"idp_provider"`
}

type InternalNetworkDetectionControl struct {
	Action         string         `json:"action" tfsdk:"action"`
	AgentDetection *bool          `json:"agentDetection,omitempty" tfsdk:"agent_detection"`
	HostDetection  *HostDetection `json:"hostDetection,omitempty" tfsdk:"host_detection"`
}

type HostDetection struct {
	ExpectedIpAddresses []string `json:"expectedIpAddresses,omitempty" tfsdk:"expected_ip_addresses"`
	Fqdn                string   `json:"fqdn" tfsdk:"fqdn"`
}

// pinnedShortcuts and sections are on the wire but not in the spec, so there
// are no attributes for them.
type ManagedShortcutsControl struct {
	Mode      string            `json:"mode" tfsdk:"mode"`
	Shortcuts []ManagedShortcut `json:"shortcuts,omitempty" tfsdk:"shortcuts"`
}

type ManagedShortcut struct {
	Name           string  `json:"name" tfsdk:"name"`
	Pinned         *bool   `json:"pinned,omitempty" tfsdk:"pinned"`
	ShortcutIconId *string `json:"shortcutIconId,omitempty" tfsdk:"shortcut_icon_id"`
	Url            string  `json:"url" tfsdk:"url"`
}

type NewTabPageControl struct {
	CustomUrl *string `json:"customUrl,omitempty" tfsdk:"custom_url"`
	PageType  string  `json:"pageType" tfsdk:"page_type"`
}

type OnBrowserStartupControl struct {
	Action      string   `json:"action" tfsdk:"action"`
	Recommended *bool    `json:"recommended,omitempty" tfsdk:"recommended"`
	UrlsToOpen  []string `json:"urlsToOpen,omitempty" tfsdk:"urls_to_open"`
}

type OnboardingWizardControl struct {
	Enabled bool                   `json:"enabled" tfsdk:"enabled"`
	Steps   *OnboardingWizardSteps `json:"steps,omitempty" tfsdk:"steps"`
}

// The handler builds all eight whenever enabled is true, so a response that
// carries steps carries every one of them.
type OnboardingWizardSteps struct {
	Customize       *OnboardingStep        `json:"customize,omitempty" tfsdk:"customize"`
	Extension       *OnboardingStep        `json:"extension,omitempty" tfsdk:"extension"`
	Import          *OnboardingStep        `json:"import,omitempty" tfsdk:"import"`
	Mobile          *OnboardingStep        `json:"mobile,omitempty" tfsdk:"mobile"`
	PasswordManager *OnboardingStep        `json:"passwordManager,omitempty" tfsdk:"password_manager"`
	Policy          *OnboardingStep        `json:"policy,omitempty" tfsdk:"policy"`
	Restriction     *OnboardingStep        `json:"restriction,omitempty" tfsdk:"restriction"`
	Welcome         *OnboardingWelcomeStep `json:"welcome,omitempty" tfsdk:"welcome"`
}

type OnboardingStep struct {
	Enabled *bool `json:"enabled,omitempty" tfsdk:"enabled"`
}

// Welcome is the only step with more than a flag.
type OnboardingWelcomeStep struct {
	Description *string                `json:"description,omitempty" tfsdk:"description"`
	Enabled     *bool                  `json:"enabled,omitempty" tfsdk:"enabled"`
	Link        *OnboardingWelcomeLink `json:"link,omitempty" tfsdk:"link"`
	Title       *string                `json:"title,omitempty" tfsdk:"title"`
}

type OnboardingWelcomeLink struct {
	Label string `json:"label" tfsdk:"label"`
	Url   string `json:"url" tfsdk:"url"`
}

type ProfileSyncControl struct {
	Mode      string   `json:"mode" tfsdk:"mode"`
	SyncMode  *string  `json:"syncMode,omitempty" tfsdk:"sync_mode"`
	SyncTypes []string `json:"syncTypes,omitempty" tfsdk:"sync_types"`
}

type ProxyAutoConfigurationPacFileControl struct {
	Mode      string  `json:"mode" tfsdk:"mode"`
	PacFileId *string `json:"pacFileId,omitempty" tfsdk:"pac_file_id"`
}

type RequestDesktopMobileSiteControl struct {
	Rules []RequestDesktopMobileSiteRule `json:"rules" tfsdk:"rules"`
}

type RequestDesktopMobileSiteRule struct {
	Domain string `json:"domain" tfsdk:"domain"`
	Mode   string `json:"mode" tfsdk:"mode"`
}

type SearchEngineContentFilteringControl struct {
	Action  string         `json:"action" tfsdk:"action"`
	Engines []SearchEngine `json:"engines,omitempty" tfsdk:"engines"`
}

type SearchEngine struct {
	Name string `json:"name" tfsdk:"name"`
}

type SidebarControl struct {
	Action    string            `json:"action" tfsdk:"action"`
	Shortcuts []SidebarShortcut `json:"shortcuts,omitempty" tfsdk:"shortcuts"`
}

type SidebarShortcut struct {
	Name           string  `json:"name" tfsdk:"name"`
	OpenInSideview *bool   `json:"openInSideview,omitempty" tfsdk:"open_in_sideview"`
	ShortcutIconId *string `json:"shortcutIconId,omitempty" tfsdk:"shortcut_icon_id"`
	Url            string  `json:"url" tfsdk:"url"`
}

type EulaControl struct {
	Enabled   bool    `json:"enabled" tfsdk:"enabled"`
	Title     *string `json:"title,omitempty" tfsdk:"title"`
	ContentId *string `json:"contentId,omitempty" tfsdk:"content_id"`
}

// webApps is sent even when empty: the API requires the key, and [] means no
// app is force-installed.
type WebAppForceListControl struct {
	WebApps []WebAppForceListWebApp `json:"webApps" tfsdk:"web_apps"`
}

type WebAppForceListWebApp struct {
	URL                   string      `json:"url" tfsdk:"url"`
	DisplayName           *string     `json:"displayName,omitempty" tfsdk:"display_name"`
	FallbackName          *string     `json:"fallbackName,omitempty" tfsdk:"fallback_name"`
	LaunchContainer       *string     `json:"launchContainer,omitempty" tfsdk:"launch_container"`
	CreateDesktopShortcut *bool       `json:"createDesktopShortcut,omitempty" tfsdk:"create_desktop_shortcut"`
	InstallAsShortcut     *bool       `json:"installAsShortcut,omitempty" tfsdk:"install_as_shortcut"`
	WebAppIcon            *WebAppIcon `json:"webAppIcon,omitempty" tfsdk:"web_app_icon"`
}

// Either webAppIconId or iconUrl with iconHash, read back the way it was sent.
type WebAppIcon struct {
	WebAppIconId *string `json:"webAppIconId,omitempty" tfsdk:"web_app_icon_id"`
	IconUrl      *string `json:"iconUrl,omitempty" tfsdk:"icon_url"`
	IconHash     *string `json:"iconHash,omitempty" tfsdk:"icon_hash"`
}
