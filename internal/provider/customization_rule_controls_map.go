// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
)

// customizationControlsBody is the `controls` object. Every field is omitempty:
// the API takes only the controls actually configured and requires at least one
// (minProperties: 1). The GET returns the same shape, so this type is also the
// decode target for a response.
type customizationControlsBody struct {
	AdminMessages                       *customizationAdminMessagesBody                       `json:"adminMessages,omitempty"`
	AiAssistant                         *customizationAiAssistantBody                         `json:"aiAssistant,omitempty"`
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
func customizationControlsToState(ctx context.Context, sent, got *customizationControlsBody, diags *diag.Diagnostics) gen.ControlsValue {
	if sent == nil && got == nil {
		return gen.NewControlsValueNull()
	}
	if sent == nil {
		sent = &customizationControlsBody{}
	}
	if got == nil {
		got = &customizationControlsBody{}
	}

	v, d := gen.NewControlsValue(gen.ControlsValue{}.AttributeTypes(ctx), map[string]attr.Value{
		"admin_messages":                         customizationAdminMessagesToState(ctx, sent.AdminMessages, got.AdminMessages, gen.AdminMessagesValue{}.AttributeTypes(ctx), diags),
		"ai_assistant":                           customizationAiAssistantToState(ctx, sent.AiAssistant, got.AiAssistant, gen.AiAssistantValue{}.AttributeTypes(ctx), diags),
		"auto_launch_external_applications":      customizationAutoLaunchExternalApplicationsToState(ctx, sent.AutoLaunchExternalApplications, got.AutoLaunchExternalApplications, gen.AutoLaunchExternalApplicationsValue{}.AttributeTypes(ctx), diags),
		"automatic_client_certificate_selection": customizationAutomaticClientCertificateSelectionToState(ctx, sent.AutomaticClientCertificateSelection, got.AutomaticClientCertificateSelection, gen.AutomaticClientCertificateSelectionValue{}.AttributeTypes(ctx), diags),
		"background_image":                       customizationBackgroundImageToState(sent.BackgroundImage, got.BackgroundImage, gen.BackgroundImageValue{}.AttributeTypes(ctx), diags),
		"brand_color":                            customizationBrandColorToState(sent.BrandColor, got.BrandColor, gen.BrandColorValue{}.AttributeTypes(ctx), diags),
		"browser_icon":                           customizationBrowserIconToState(sent.BrowserIcon, got.BrowserIcon, gen.BrowserIconValue{}.AttributeTypes(ctx), diags),
		"built_in_dns_client":                    customizationActionToState(sent.BuiltInDnsClient, got.BuiltInDnsClient, gen.BuiltInDnsClientValue{}.AttributeTypes(ctx), diags),
		"cached_session_duration":                customizationCachedSessionDurationToState(sent.CachedSessionDuration, got.CachedSessionDuration, gen.CachedSessionDurationValue{}.AttributeTypes(ctx), diags),
		"company_logo":                           customizationCompanyLogoToState(sent.CompanyLogo, got.CompanyLogo, gen.CompanyLogoValue{}.AttributeTypes(ctx), diags),
		"company_name":                           customizationCompanyNameToState(sent.CompanyName, got.CompanyName, gen.CompanyNameValue{}.AttributeTypes(ctx), diags),
		"custom_browser_preferences":             customizationCustomBrowserPreferencesToState(sent.CustomBrowserPreferences, got.CustomBrowserPreferences, gen.CustomBrowserPreferencesValue{}.AttributeTypes(ctx), diags),
		"custom_http_header":                     customizationCustomHttpHeaderToState(sent.CustomHttpHeader, got.CustomHttpHeader, gen.CustomHttpHeaderValue{}.AttributeTypes(ctx), diags),
		"custom_notice":                          customizationCustomNoticeToState(sent.CustomNotice, got.CustomNotice, gen.CustomNoticeValue{}.AttributeTypes(ctx), diags),
		"custom_profile_preferences":             customizationCustomProfilePreferencesToState(sent.CustomProfilePreferences, got.CustomProfilePreferences, gen.CustomProfilePreferencesValue{}.AttributeTypes(ctx), diags),
		"custom_texts":                           customizationCustomTextsToState(ctx, sent.CustomTexts, got.CustomTexts, gen.CustomTextsValue{}.AttributeTypes(ctx), diags),
		"default_ai_provider":                    customizationDefaultAiProviderToState(sent.DefaultAiProvider, got.DefaultAiProvider, gen.DefaultAiProviderValue{}.AttributeTypes(ctx), diags),
		"default_search_provider":                customizationDefaultSearchProviderToState(sent.DefaultSearchProvider, got.DefaultSearchProvider, gen.DefaultSearchProviderValue{}.AttributeTypes(ctx), diags),
		"deployment_upgrade":                     customizationDeploymentUpgradeToState(ctx, sent.DeploymentUpgrade, got.DeploymentUpgrade, gen.DeploymentUpgradeValue{}.AttributeTypes(ctx), diags),
		"desktop_sharing":                        customizationActionToState(sent.DesktopSharing, got.DesktopSharing, gen.DesktopSharingValue{}.AttributeTypes(ctx), diags),
		"enterprise_browser_policies":            customizationEnterpriseBrowserPoliciesToState(ctx, sent.EnterpriseBrowserPolicies, got.EnterpriseBrowserPolicies, gen.EnterpriseBrowserPoliciesValue{}.AttributeTypes(ctx), diags),
		"extension_force_install":                customizationExtensionForceInstallToState(ctx, sent.ExtensionForceInstall, got.ExtensionForceInstall, gen.ExtensionForceInstallValue{}.AttributeTypes(ctx), diags),
		"force_page_refresh_on_policy_update":    customizationActionToState(sent.ForcePageRefreshOnPolicyUpdate, got.ForcePageRefreshOnPolicyUpdate, gen.ForcePageRefreshOnPolicyUpdateValue{}.AttributeTypes(ctx), diags),
		"history_collection":                     customizationActionToState(sent.HistoryCollection, got.HistoryCollection, gen.HistoryCollectionValue{}.AttributeTypes(ctx), diags),
		"home_page":                              customizationHomePageToState(sent.HomePage, got.HomePage, gen.HomePageValue{}.AttributeTypes(ctx), diags),
		"identity_provider_synced_shortcuts":     customizationIdentityProviderSyncedShortcutsToState(sent.IdentityProviderSyncedShortcuts, got.IdentityProviderSyncedShortcuts, gen.IdentityProviderSyncedShortcutsValue{}.AttributeTypes(ctx), diags),
		"incognito":                              customizationActionToState(sent.Incognito, got.Incognito, gen.IncognitoValue{}.AttributeTypes(ctx), diags),
		"internal_network_detection":             customizationInternalNetworkDetectionToState(ctx, sent.InternalNetworkDetection, got.InternalNetworkDetection, gen.InternalNetworkDetectionValue{}.AttributeTypes(ctx), diags),
		"managed_shortcuts":                      customizationManagedShortcutsToState(ctx, sent.ManagedShortcuts, got.ManagedShortcuts, gen.ManagedShortcutsValue{}.AttributeTypes(ctx), diags),
		"microsoft_auto_sso":                     customizationActionToState(sent.MicrosoftAutoSso, got.MicrosoftAutoSso, gen.MicrosoftAutoSsoValue{}.AttributeTypes(ctx), diags),
		"new_tab_page":                           customizationNewTabPageToState(sent.NewTabPage, got.NewTabPage, gen.NewTabPageValue{}.AttributeTypes(ctx), diags),
		"on_browser_startup":                     customizationOnBrowserStartupToState(sent.OnBrowserStartup, got.OnBrowserStartup, gen.OnBrowserStartupValue{}.AttributeTypes(ctx), diags),
		"onboarding_wizard":                      customizationOnboardingWizardToState(ctx, sent.OnboardingWizard, got.OnboardingWizard, gen.OnboardingWizardValue{}.AttributeTypes(ctx), diags),
		"page_translation_google_translate":      customizationActionToState(sent.PageTranslationGoogleTranslate, got.PageTranslationGoogleTranslate, gen.PageTranslationGoogleTranslateValue{}.AttributeTypes(ctx), diags),
		"prisma_browser_desktop_extender":        customizationPrismaBrowserDesktopExtenderToState(ctx, sent.PrismaBrowserDesktopExtender, got.PrismaBrowserDesktopExtender, gen.PrismaBrowserDesktopExtenderValue{}.AttributeTypes(ctx), diags),
		"profile_sync":                           customizationProfileSyncToState(sent.ProfileSync, got.ProfileSync, gen.ProfileSyncValue{}.AttributeTypes(ctx), diags),
		"proxy_auto_configuration_pac_file":      customizationProxyAutoConfigurationPacFileToState(sent.ProxyAutoConfigurationPacFile, got.ProxyAutoConfigurationPacFile, gen.ProxyAutoConfigurationPacFileValue{}.AttributeTypes(ctx), diags),
		"real_user_monitoring":                   customizationActionToState(sent.RealUserMonitoring, got.RealUserMonitoring, gen.RealUserMonitoringValue{}.AttributeTypes(ctx), diags),
		"report_an_issue":                        customizationActionToState(sent.ReportAnIssue, got.ReportAnIssue, gen.ReportAnIssueValue{}.AttributeTypes(ctx), diags),
		"request_desktop_mobile_site":            customizationRequestDesktopMobileSiteToState(ctx, sent.RequestDesktopMobileSite, got.RequestDesktopMobileSite, gen.RequestDesktopMobileSiteValue{}.AttributeTypes(ctx), diags),
		"search_engine_content_filtering":        customizationSearchEngineContentFilteringToState(ctx, sent.SearchEngineContentFiltering, got.SearchEngineContentFiltering, gen.SearchEngineContentFilteringValue{}.AttributeTypes(ctx), diags),
		"search_suggestions":                     customizationActionToState(sent.SearchSuggestions, got.SearchSuggestions, gen.SearchSuggestionsValue{}.AttributeTypes(ctx), diags),
		"sidebar":                                customizationSidebarToState(ctx, sent.Sidebar, got.Sidebar, gen.SidebarValue{}.AttributeTypes(ctx), diags),
		"suggest_default_browser":                customizationActionToState(sent.SuggestDefaultBrowser, got.SuggestDefaultBrowser, gen.SuggestDefaultBrowserValue{}.AttributeTypes(ctx), diags),
		"theme_color":                            customizationThemeColorToState(sent.ThemeColor, got.ThemeColor, gen.ThemeColorValue{}.AttributeTypes(ctx), diags),
		"traffic_flow":                           customizationActionToState(sent.TrafficFlow, got.TrafficFlow, gen.TrafficFlowValue{}.AttributeTypes(ctx), diags),
		"user_agent":                             customizationUserAgentToState(sent.UserAgent, got.UserAgent, gen.UserAgentValue{}.AttributeTypes(ctx), diags),
		"web_app_force_list":                     customizationWebAppForceListToState(ctx, sent.WebAppForceList, got.WebAppForceList, gen.WebAppForceListValue{}.AttributeTypes(ctx), diags),
	})
	diags.Append(d...)
	return v
}
