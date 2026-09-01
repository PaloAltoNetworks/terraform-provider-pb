// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
)

// customizationControlsBody is the `controls` object. Every field is omitempty:
// the API takes only the controls actually configured and requires at least one
// (minProperties: 1). The GET returns the same shape, so this type is also the
// decode target for a response.
type customizationControlsBody struct {
	AdminMessages                       *customizationAdminMessagesBody                       `json:"adminMessages,omitempty"`
	AiAssistant                         *customizationAiAssistantBody                         `json:"aiAssistant,omitempty"`
	AuthProxy                           *customizationActionBody                              `json:"authProxy,omitempty"`
	AutoLaunchExternalApplications      *customizationAutoLaunchExternalApplicationsBody      `json:"autoLaunchExternalApplications,omitempty"`
	AutomaticClientCertificateSelection *customizationAutomaticClientCertificateSelectionBody `json:"automaticClientCertificateSelection,omitempty"`
	BackgroundImage                     *customizationBackgroundImageBody                     `json:"backgroundImage,omitempty"`
	BrandColor                          *customizationBrandColorBody                          `json:"brandColor,omitempty"`
	BrowserIcon                         *customizationBrowserIconBody                         `json:"browserIcon,omitempty"`
	BuiltInDnsClient                    *customizationActionBody                              `json:"builtInDnsClient,omitempty"`
	CachedSessionDuration               *customizationCachedSessionDurationBody               `json:"cachedSessionDuration,omitempty"`
	CompanyLogo                         *customizationCompanyLogoBody                         `json:"companyLogo,omitempty"`
	CompanyName                         *customizationCompanyNameBody                         `json:"companyName,omitempty"`
	CustomBrowserPreferences            *customizationCustomBrowserPreferencesBody            `json:"customBrowserPreferences,omitempty"`
	CustomHttpHeader                    *customizationCustomHttpHeaderBody                    `json:"customHttpHeader,omitempty"`
	CustomNotice                        *customizationCustomNoticeBody                        `json:"customNotice,omitempty"`
	CustomProfilePreferences            *customizationCustomProfilePreferencesBody            `json:"customProfilePreferences,omitempty"`
	CustomTexts                         *customizationCustomTextsBody                         `json:"customTexts,omitempty"`
	DefaultAiProvider                   *customizationDefaultAiProviderBody                   `json:"defaultAiProvider,omitempty"`
	DefaultSearchProvider               *customizationDefaultSearchProviderBody               `json:"defaultSearchProvider,omitempty"`
	DeploymentUpgrade                   *customizationDeploymentUpgradeBody                   `json:"deploymentUpgrade,omitempty"`
	DesktopSharing                      *customizationActionBody                              `json:"desktopSharing,omitempty"`
	EnterpriseBrowserPolicies           *customizationEnterpriseBrowserPoliciesBody           `json:"enterpriseBrowserPolicies,omitempty"`
	ExtensionForceInstall               *customizationExtensionForceInstallBody               `json:"extensionForceInstall,omitempty"`
	ForcePageRefreshOnPolicyUpdate      *customizationActionBody                              `json:"forcePageRefreshOnPolicyUpdate,omitempty"`
	HistoryCollection                   *customizationActionBody                              `json:"historyCollection,omitempty"`
	HomePage                            *customizationHomePageBody                            `json:"homePage,omitempty"`
	IdentityProviderSyncedShortcuts     *customizationIdentityProviderSyncedShortcutsBody     `json:"identityProviderSyncedShortcuts,omitempty"`
	Incognito                           *customizationActionBody                              `json:"incognito,omitempty"`
	InternalNetworkDetection            *customizationInternalNetworkDetectionBody            `json:"internalNetworkDetection,omitempty"`
	ManagedShortcuts                    *customizationManagedShortcutsBody                    `json:"managedShortcuts,omitempty"`
	MicrosoftAutoSso                    *customizationActionBody                              `json:"microsoftAutoSso,omitempty"`
	NewTabPage                          *customizationNewTabPageBody                          `json:"newTabPage,omitempty"`
	OnBrowserStartup                    *customizationOnBrowserStartupBody                    `json:"onBrowserStartup,omitempty"`
	OnboardingWizard                    *customizationOnboardingWizardBody                    `json:"onboardingWizard,omitempty"`
	OnboardingWizardMobile              *customizationOnboardingWizardMobileBody              `json:"onboardingWizardMobile,omitempty"`
	PageTranslationGoogleTranslate      *customizationActionBody                              `json:"pageTranslationGoogleTranslate,omitempty"`
	PrismaBrowserDesktopExtender        *customizationPrismaBrowserDesktopExtenderBody        `json:"prismaBrowserDesktopExtender,omitempty"`
	ProfileSync                         *customizationProfileSyncBody                         `json:"profileSync,omitempty"`
	ProxyAutoConfigurationPacFile       *customizationProxyAutoConfigurationPacFileBody       `json:"proxyAutoConfigurationPacFile,omitempty"`
	RealUserMonitoring                  *customizationActionBody                              `json:"realUserMonitoring,omitempty"`
	ReportAnIssue                       *customizationActionBody                              `json:"reportAnIssue,omitempty"`
	RequestDesktopMobileSite            *customizationRequestDesktopMobileSiteBody            `json:"requestDesktopMobileSite,omitempty"`
	SearchEngineContentFiltering        *customizationSearchEngineContentFilteringBody        `json:"searchEngineContentFiltering,omitempty"`
	SearchSuggestions                   *customizationActionBody                              `json:"searchSuggestions,omitempty"`
	Sidebar                             *customizationSidebarBody                             `json:"sidebar,omitempty"`
	SuggestDefaultBrowser               *customizationActionBody                              `json:"suggestDefaultBrowser,omitempty"`
	ThemeColor                          *customizationThemeColorBody                          `json:"themeColor,omitempty"`
	TrafficFlow                         *customizationActionBody                              `json:"trafficFlow,omitempty"`
	UserAgent                           *customizationUserAgentBody                           `json:"userAgent,omitempty"`
	WebAppForceList                     *customizationWebAppForceListBody                     `json:"webAppForceList,omitempty"`
}

// customizationControlsToBody translates the planned controls into the payload.
func customizationControlsToBody(ctx context.Context, c gen.ControlsValue, diags *diag.Diagnostics) *customizationControlsBody {
	if c.IsNull() || c.IsUnknown() {
		return nil
	}
	return &customizationControlsBody{
		AdminMessages:                       customizationAdminMessagesToBody(ctx, c.AdminMessages, diags),
		AiAssistant:                         customizationAiAssistantToBody(ctx, c.AiAssistant, diags),
		AuthProxy:                           customizationActionToBody(ctx, c.AuthProxy, diags),
		AutoLaunchExternalApplications:      customizationAutoLaunchExternalApplicationsToBody(ctx, c.AutoLaunchExternalApplications, diags),
		AutomaticClientCertificateSelection: customizationAutomaticClientCertificateSelectionToBody(ctx, c.AutomaticClientCertificateSelection, diags),
		BackgroundImage:                     customizationBackgroundImageToBody(ctx, c.BackgroundImage, diags),
		BrandColor:                          customizationBrandColorToBody(ctx, c.BrandColor, diags),
		BrowserIcon:                         customizationBrowserIconToBody(ctx, c.BrowserIcon, diags),
		BuiltInDnsClient:                    customizationActionToBody(ctx, c.BuiltInDnsClient, diags),
		CachedSessionDuration:               customizationCachedSessionDurationToBody(ctx, c.CachedSessionDuration, diags),
		CompanyLogo:                         customizationCompanyLogoToBody(ctx, c.CompanyLogo, diags),
		CompanyName:                         customizationCompanyNameToBody(ctx, c.CompanyName, diags),
		CustomBrowserPreferences:            customizationCustomBrowserPreferencesToBody(ctx, c.CustomBrowserPreferences, diags),
		CustomHttpHeader:                    customizationCustomHttpHeaderToBody(ctx, c.CustomHttpHeader, diags),
		CustomNotice:                        customizationCustomNoticeToBody(ctx, c.CustomNotice, diags),
		CustomProfilePreferences:            customizationCustomProfilePreferencesToBody(ctx, c.CustomProfilePreferences, diags),
		CustomTexts:                         customizationCustomTextsToBody(ctx, c.CustomTexts, diags),
		DefaultAiProvider:                   customizationDefaultAiProviderToBody(ctx, c.DefaultAiProvider, diags),
		DefaultSearchProvider:               customizationDefaultSearchProviderToBody(ctx, c.DefaultSearchProvider, diags),
		DeploymentUpgrade:                   customizationDeploymentUpgradeToBody(ctx, c.DeploymentUpgrade, diags),
		DesktopSharing:                      customizationActionToBody(ctx, c.DesktopSharing, diags),
		EnterpriseBrowserPolicies:           customizationEnterpriseBrowserPoliciesToBody(ctx, c.EnterpriseBrowserPolicies, diags),
		ExtensionForceInstall:               customizationExtensionForceInstallToBody(ctx, c.ExtensionForceInstall, diags),
		ForcePageRefreshOnPolicyUpdate:      customizationActionToBody(ctx, c.ForcePageRefreshOnPolicyUpdate, diags),
		HistoryCollection:                   customizationActionToBody(ctx, c.HistoryCollection, diags),
		HomePage:                            customizationHomePageToBody(ctx, c.HomePage, diags),
		IdentityProviderSyncedShortcuts:     customizationIdentityProviderSyncedShortcutsToBody(ctx, c.IdentityProviderSyncedShortcuts, diags),
		Incognito:                           customizationActionToBody(ctx, c.Incognito, diags),
		InternalNetworkDetection:            customizationInternalNetworkDetectionToBody(ctx, c.InternalNetworkDetection, diags),
		ManagedShortcuts:                    customizationManagedShortcutsToBody(ctx, c.ManagedShortcuts, diags),
		MicrosoftAutoSso:                    customizationActionToBody(ctx, c.MicrosoftAutoSso, diags),
		NewTabPage:                          customizationNewTabPageToBody(ctx, c.NewTabPage, diags),
		OnBrowserStartup:                    customizationOnBrowserStartupToBody(ctx, c.OnBrowserStartup, diags),
		OnboardingWizard:                    customizationOnboardingWizardToBody(ctx, c.OnboardingWizard, diags),
		OnboardingWizardMobile:              customizationOnboardingWizardMobileToBody(ctx, c.OnboardingWizardMobile, diags),
		PageTranslationGoogleTranslate:      customizationActionToBody(ctx, c.PageTranslationGoogleTranslate, diags),
		PrismaBrowserDesktopExtender:        customizationPrismaBrowserDesktopExtenderToBody(ctx, c.PrismaBrowserDesktopExtender, diags),
		ProfileSync:                         customizationProfileSyncToBody(ctx, c.ProfileSync, diags),
		ProxyAutoConfigurationPacFile:       customizationProxyAutoConfigurationPacFileToBody(ctx, c.ProxyAutoConfigurationPacFile, diags),
		RealUserMonitoring:                  customizationActionToBody(ctx, c.RealUserMonitoring, diags),
		ReportAnIssue:                       customizationActionToBody(ctx, c.ReportAnIssue, diags),
		RequestDesktopMobileSite:            customizationRequestDesktopMobileSiteToBody(ctx, c.RequestDesktopMobileSite, diags),
		SearchEngineContentFiltering:        customizationSearchEngineContentFilteringToBody(ctx, c.SearchEngineContentFiltering, diags),
		SearchSuggestions:                   customizationActionToBody(ctx, c.SearchSuggestions, diags),
		Sidebar:                             customizationSidebarToBody(ctx, c.Sidebar, diags),
		SuggestDefaultBrowser:               customizationActionToBody(ctx, c.SuggestDefaultBrowser, diags),
		ThemeColor:                          customizationThemeColorToBody(ctx, c.ThemeColor, diags),
		TrafficFlow:                         customizationActionToBody(ctx, c.TrafficFlow, diags),
		UserAgent:                           customizationUserAgentToBody(ctx, c.UserAgent, diags),
		WebAppForceList:                     customizationWebAppForceListToBody(ctx, c.WebAppForceList, diags),
	}
}

// customizationControlsToState builds state from what was sent and what came
// back, preferring the response field by field.
// It takes the attribute types rather than naming a generated package and
// returns a plain object, so the resource and the data source — which have
// separate generated copies of all 94 types — share one implementation.
func customizationControlsToState(ctx context.Context, sent, got *customizationControlsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if sent == nil && got == nil {
		return types.ObjectNull(attrTypes)
	}
	if sent == nil {
		sent = &customizationControlsBody{}
	}
	if got == nil {
		got = &customizationControlsBody{}
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"admin_messages":                         customizationAdminMessagesToState(ctx, sent.AdminMessages, got.AdminMessages, childTypes(attrTypes, "admin_messages"), diags),
		"ai_assistant":                           customizationAiAssistantToState(ctx, sent.AiAssistant, got.AiAssistant, childTypes(attrTypes, "ai_assistant"), diags),
		"auth_proxy":                             customizationActionToState(sent.AuthProxy, got.AuthProxy, childTypes(attrTypes, "auth_proxy"), diags),
		"auto_launch_external_applications":      customizationAutoLaunchExternalApplicationsToState(ctx, sent.AutoLaunchExternalApplications, got.AutoLaunchExternalApplications, childTypes(attrTypes, "auto_launch_external_applications"), diags),
		"automatic_client_certificate_selection": customizationAutomaticClientCertificateSelectionToState(ctx, sent.AutomaticClientCertificateSelection, got.AutomaticClientCertificateSelection, childTypes(attrTypes, "automatic_client_certificate_selection"), diags),
		"background_image":                       customizationBackgroundImageToState(sent.BackgroundImage, got.BackgroundImage, childTypes(attrTypes, "background_image"), diags),
		"brand_color":                            customizationBrandColorToState(sent.BrandColor, got.BrandColor, childTypes(attrTypes, "brand_color"), diags),
		"browser_icon":                           customizationBrowserIconToState(sent.BrowserIcon, got.BrowserIcon, childTypes(attrTypes, "browser_icon"), diags),
		"built_in_dns_client":                    customizationActionToState(sent.BuiltInDnsClient, got.BuiltInDnsClient, childTypes(attrTypes, "built_in_dns_client"), diags),
		"cached_session_duration":                customizationCachedSessionDurationToState(sent.CachedSessionDuration, got.CachedSessionDuration, childTypes(attrTypes, "cached_session_duration"), diags),
		"company_logo":                           customizationCompanyLogoToState(sent.CompanyLogo, got.CompanyLogo, childTypes(attrTypes, "company_logo"), diags),
		"company_name":                           customizationCompanyNameToState(sent.CompanyName, got.CompanyName, childTypes(attrTypes, "company_name"), diags),
		"custom_browser_preferences":             customizationCustomBrowserPreferencesToState(sent.CustomBrowserPreferences, got.CustomBrowserPreferences, childTypes(attrTypes, "custom_browser_preferences"), diags),
		"custom_http_header":                     customizationCustomHttpHeaderToState(sent.CustomHttpHeader, got.CustomHttpHeader, childTypes(attrTypes, "custom_http_header"), diags),
		"custom_notice":                          customizationCustomNoticeToState(sent.CustomNotice, got.CustomNotice, childTypes(attrTypes, "custom_notice"), diags),
		"custom_profile_preferences":             customizationCustomProfilePreferencesToState(sent.CustomProfilePreferences, got.CustomProfilePreferences, childTypes(attrTypes, "custom_profile_preferences"), diags),
		"custom_texts":                           customizationCustomTextsToState(ctx, sent.CustomTexts, got.CustomTexts, childTypes(attrTypes, "custom_texts"), diags),
		"default_ai_provider":                    customizationDefaultAiProviderToState(sent.DefaultAiProvider, got.DefaultAiProvider, childTypes(attrTypes, "default_ai_provider"), diags),
		"default_search_provider":                customizationDefaultSearchProviderToState(sent.DefaultSearchProvider, got.DefaultSearchProvider, childTypes(attrTypes, "default_search_provider"), diags),
		"deployment_upgrade":                     customizationDeploymentUpgradeToState(sent.DeploymentUpgrade, got.DeploymentUpgrade, childTypes(attrTypes, "deployment_upgrade"), diags),
		"desktop_sharing":                        customizationActionToState(sent.DesktopSharing, got.DesktopSharing, childTypes(attrTypes, "desktop_sharing"), diags),
		"enterprise_browser_policies":            customizationEnterpriseBrowserPoliciesToState(ctx, sent.EnterpriseBrowserPolicies, got.EnterpriseBrowserPolicies, childTypes(attrTypes, "enterprise_browser_policies"), diags),
		"extension_force_install":                customizationExtensionForceInstallToState(ctx, sent.ExtensionForceInstall, got.ExtensionForceInstall, childTypes(attrTypes, "extension_force_install"), diags),
		"force_page_refresh_on_policy_update":    customizationActionToState(sent.ForcePageRefreshOnPolicyUpdate, got.ForcePageRefreshOnPolicyUpdate, childTypes(attrTypes, "force_page_refresh_on_policy_update"), diags),
		"history_collection":                     customizationActionToState(sent.HistoryCollection, got.HistoryCollection, childTypes(attrTypes, "history_collection"), diags),
		"home_page":                              customizationHomePageToState(sent.HomePage, got.HomePage, childTypes(attrTypes, "home_page"), diags),
		"identity_provider_synced_shortcuts":     customizationIdentityProviderSyncedShortcutsToState(sent.IdentityProviderSyncedShortcuts, got.IdentityProviderSyncedShortcuts, childTypes(attrTypes, "identity_provider_synced_shortcuts"), diags),
		"incognito":                              customizationActionToState(sent.Incognito, got.Incognito, childTypes(attrTypes, "incognito"), diags),
		"internal_network_detection":             customizationInternalNetworkDetectionToState(sent.InternalNetworkDetection, got.InternalNetworkDetection, childTypes(attrTypes, "internal_network_detection"), diags),
		"managed_shortcuts":                      customizationManagedShortcutsToState(ctx, sent.ManagedShortcuts, got.ManagedShortcuts, childTypes(attrTypes, "managed_shortcuts"), diags),
		"microsoft_auto_sso":                     customizationActionToState(sent.MicrosoftAutoSso, got.MicrosoftAutoSso, childTypes(attrTypes, "microsoft_auto_sso"), diags),
		"new_tab_page":                           customizationNewTabPageToState(sent.NewTabPage, got.NewTabPage, childTypes(attrTypes, "new_tab_page"), diags),
		"on_browser_startup":                     customizationOnBrowserStartupToState(sent.OnBrowserStartup, got.OnBrowserStartup, childTypes(attrTypes, "on_browser_startup"), diags),
		"onboarding_wizard":                      customizationOnboardingWizardToState(sent.OnboardingWizard, got.OnboardingWizard, childTypes(attrTypes, "onboarding_wizard"), diags),
		"onboarding_wizard_mobile":               customizationOnboardingWizardMobileToState(sent.OnboardingWizardMobile, got.OnboardingWizardMobile, childTypes(attrTypes, "onboarding_wizard_mobile"), diags),
		"page_translation_google_translate":      customizationActionToState(sent.PageTranslationGoogleTranslate, got.PageTranslationGoogleTranslate, childTypes(attrTypes, "page_translation_google_translate"), diags),
		"prisma_browser_desktop_extender":        customizationPrismaBrowserDesktopExtenderToState(ctx, sent.PrismaBrowserDesktopExtender, got.PrismaBrowserDesktopExtender, childTypes(attrTypes, "prisma_browser_desktop_extender"), diags),
		"profile_sync":                           customizationProfileSyncToState(sent.ProfileSync, got.ProfileSync, childTypes(attrTypes, "profile_sync"), diags),
		"proxy_auto_configuration_pac_file":      customizationProxyAutoConfigurationPacFileToState(sent.ProxyAutoConfigurationPacFile, got.ProxyAutoConfigurationPacFile, childTypes(attrTypes, "proxy_auto_configuration_pac_file"), diags),
		"real_user_monitoring":                   customizationActionToState(sent.RealUserMonitoring, got.RealUserMonitoring, childTypes(attrTypes, "real_user_monitoring"), diags),
		"report_an_issue":                        customizationActionToState(sent.ReportAnIssue, got.ReportAnIssue, childTypes(attrTypes, "report_an_issue"), diags),
		"request_desktop_mobile_site":            customizationRequestDesktopMobileSiteToState(ctx, sent.RequestDesktopMobileSite, got.RequestDesktopMobileSite, childTypes(attrTypes, "request_desktop_mobile_site"), diags),
		"search_engine_content_filtering":        customizationSearchEngineContentFilteringToState(ctx, sent.SearchEngineContentFiltering, got.SearchEngineContentFiltering, childTypes(attrTypes, "search_engine_content_filtering"), diags),
		"search_suggestions":                     customizationActionToState(sent.SearchSuggestions, got.SearchSuggestions, childTypes(attrTypes, "search_suggestions"), diags),
		"sidebar":                                customizationSidebarToState(ctx, sent.Sidebar, got.Sidebar, childTypes(attrTypes, "sidebar"), diags),
		"suggest_default_browser":                customizationActionToState(sent.SuggestDefaultBrowser, got.SuggestDefaultBrowser, childTypes(attrTypes, "suggest_default_browser"), diags),
		"theme_color":                            customizationThemeColorToState(sent.ThemeColor, got.ThemeColor, childTypes(attrTypes, "theme_color"), diags),
		"traffic_flow":                           customizationActionToState(sent.TrafficFlow, got.TrafficFlow, childTypes(attrTypes, "traffic_flow"), diags),
		"user_agent":                             customizationUserAgentToState(sent.UserAgent, got.UserAgent, childTypes(attrTypes, "user_agent"), diags),
		"web_app_force_list":                     customizationWebAppForceListToState(ctx, sent.WebAppForceList, got.WebAppForceList, childTypes(attrTypes, "web_app_force_list"), diags),
	})
	diags.Append(d...)
	return v
}
