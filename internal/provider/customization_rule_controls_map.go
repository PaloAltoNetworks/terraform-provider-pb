// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
)

// customizationControlsBody is the `controls` object. Every field is omitempty:
// the API takes only the controls actually configured and requires at least one
// (minProperties: 1). The GET returns the same shape, so this type is also the
// decode target for a response.
type customizationControlsBody struct {
	BackgroundImage                 *customizationBackgroundImageBody                 `json:"backgroundImage,omitempty"`
	BrandColor                      *customizationBrandColorBody                      `json:"brandColor,omitempty"`
	BrowserIcon                     *customizationBrowserIconBody                     `json:"browserIcon,omitempty"`
	BuiltInDnsClient                *customizationActionBody                          `json:"builtInDnsClient,omitempty"`
	CachedSessionDuration           *customizationCachedSessionDurationBody           `json:"cachedSessionDuration,omitempty"`
	CompanyLogo                     *customizationCompanyLogoBody                     `json:"companyLogo,omitempty"`
	CompanyName                     *customizationCompanyNameBody                     `json:"companyName,omitempty"`
	CustomBrowserPreferences        *customizationCustomBrowserPreferencesBody        `json:"customBrowserPreferences,omitempty"`
	CustomHttpHeader                *customizationCustomHttpHeaderBody                `json:"customHttpHeader,omitempty"`
	CustomNotice                    *customizationCustomNoticeBody                    `json:"customNotice,omitempty"`
	CustomProfilePreferences        *customizationCustomProfilePreferencesBody        `json:"customProfilePreferences,omitempty"`
	DefaultAiProvider               *customizationDefaultAiProviderBody               `json:"defaultAiProvider,omitempty"`
	DefaultSearchProvider           *customizationDefaultSearchProviderBody           `json:"defaultSearchProvider,omitempty"`
	DesktopSharing                  *customizationActionBody                          `json:"desktopSharing,omitempty"`
	ForcePageRefreshOnPolicyUpdate  *customizationActionBody                          `json:"forcePageRefreshOnPolicyUpdate,omitempty"`
	HistoryCollection               *customizationActionBody                          `json:"historyCollection,omitempty"`
	HomePage                        *customizationHomePageBody                        `json:"homePage,omitempty"`
	IdentityProviderSyncedShortcuts *customizationIdentityProviderSyncedShortcutsBody `json:"identityProviderSyncedShortcuts,omitempty"`
	Incognito                       *customizationActionBody                          `json:"incognito,omitempty"`
	MicrosoftAutoSso                *customizationActionBody                          `json:"microsoftAutoSso,omitempty"`
	NewTabPage                      *customizationNewTabPageBody                      `json:"newTabPage,omitempty"`
	OnBrowserStartup                *customizationOnBrowserStartupBody                `json:"onBrowserStartup,omitempty"`
	PageTranslationGoogleTranslate  *customizationActionBody                          `json:"pageTranslationGoogleTranslate,omitempty"`
	ProfileSync                     *customizationProfileSyncBody                     `json:"profileSync,omitempty"`
	ProxyAutoConfigurationPacFile   *customizationProxyAutoConfigurationPacFileBody   `json:"proxyAutoConfigurationPacFile,omitempty"`
	RealUserMonitoring              *customizationActionBody                          `json:"realUserMonitoring,omitempty"`
	ReportAnIssue                   *customizationActionBody                          `json:"reportAnIssue,omitempty"`
	SearchSuggestions               *customizationActionBody                          `json:"searchSuggestions,omitempty"`
	SuggestDefaultBrowser           *customizationActionBody                          `json:"suggestDefaultBrowser,omitempty"`
	ThemeColor                      *customizationThemeColorBody                      `json:"themeColor,omitempty"`
	TrafficFlow                     *customizationActionBody                          `json:"trafficFlow,omitempty"`
	UserAgent                       *customizationUserAgentBody                       `json:"userAgent,omitempty"`
}

// customizationControlsToBody translates the planned controls into the payload.
func customizationControlsToBody(ctx context.Context, c gen.ControlsValue, diags *diag.Diagnostics) *customizationControlsBody {
	if c.IsNull() || c.IsUnknown() {
		return nil
	}
	rejectUnsupportedCustomizationControls(c, diags)
	if diags.HasError() {
		return nil
	}
	return &customizationControlsBody{
		BackgroundImage:                 customizationBackgroundImageToBody(ctx, c.BackgroundImage, diags),
		BrandColor:                      customizationBrandColorToBody(ctx, c.BrandColor, diags),
		BrowserIcon:                     customizationBrowserIconToBody(ctx, c.BrowserIcon, diags),
		BuiltInDnsClient:                customizationActionToBody(ctx, c.BuiltInDnsClient, diags),
		CachedSessionDuration:           customizationCachedSessionDurationToBody(ctx, c.CachedSessionDuration, diags),
		CompanyLogo:                     customizationCompanyLogoToBody(ctx, c.CompanyLogo, diags),
		CompanyName:                     customizationCompanyNameToBody(ctx, c.CompanyName, diags),
		CustomBrowserPreferences:        customizationCustomBrowserPreferencesToBody(ctx, c.CustomBrowserPreferences, diags),
		CustomHttpHeader:                customizationCustomHttpHeaderToBody(ctx, c.CustomHttpHeader, diags),
		CustomNotice:                    customizationCustomNoticeToBody(ctx, c.CustomNotice, diags),
		CustomProfilePreferences:        customizationCustomProfilePreferencesToBody(ctx, c.CustomProfilePreferences, diags),
		DefaultAiProvider:               customizationDefaultAiProviderToBody(ctx, c.DefaultAiProvider, diags),
		DefaultSearchProvider:           customizationDefaultSearchProviderToBody(ctx, c.DefaultSearchProvider, diags),
		DesktopSharing:                  customizationActionToBody(ctx, c.DesktopSharing, diags),
		ForcePageRefreshOnPolicyUpdate:  customizationActionToBody(ctx, c.ForcePageRefreshOnPolicyUpdate, diags),
		HistoryCollection:               customizationActionToBody(ctx, c.HistoryCollection, diags),
		HomePage:                        customizationHomePageToBody(ctx, c.HomePage, diags),
		IdentityProviderSyncedShortcuts: customizationIdentityProviderSyncedShortcutsToBody(ctx, c.IdentityProviderSyncedShortcuts, diags),
		Incognito:                       customizationActionToBody(ctx, c.Incognito, diags),
		MicrosoftAutoSso:                customizationActionToBody(ctx, c.MicrosoftAutoSso, diags),
		NewTabPage:                      customizationNewTabPageToBody(ctx, c.NewTabPage, diags),
		OnBrowserStartup:                customizationOnBrowserStartupToBody(ctx, c.OnBrowserStartup, diags),
		PageTranslationGoogleTranslate:  customizationActionToBody(ctx, c.PageTranslationGoogleTranslate, diags),
		ProfileSync:                     customizationProfileSyncToBody(ctx, c.ProfileSync, diags),
		ProxyAutoConfigurationPacFile:   customizationProxyAutoConfigurationPacFileToBody(ctx, c.ProxyAutoConfigurationPacFile, diags),
		RealUserMonitoring:              customizationActionToBody(ctx, c.RealUserMonitoring, diags),
		ReportAnIssue:                   customizationActionToBody(ctx, c.ReportAnIssue, diags),
		SearchSuggestions:               customizationActionToBody(ctx, c.SearchSuggestions, diags),
		SuggestDefaultBrowser:           customizationActionToBody(ctx, c.SuggestDefaultBrowser, diags),
		ThemeColor:                      customizationThemeColorToBody(ctx, c.ThemeColor, diags),
		TrafficFlow:                     customizationActionToBody(ctx, c.TrafficFlow, diags),
		UserAgent:                       customizationUserAgentToBody(ctx, c.UserAgent, diags),
	}
}

// customizationControlsToState builds state from what was sent and what came
// back, preferring the response. Controls not yet translated resolve to null so
// none is left unknown after apply.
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

	attrs := map[string]attr.Value{
		"background_image":                    customizationBackgroundImageToState(sent.BackgroundImage, got.BackgroundImage, gen.BackgroundImageValue{}.AttributeTypes(ctx), diags),
		"brand_color":                         customizationBrandColorToState(sent.BrandColor, got.BrandColor, gen.BrandColorValue{}.AttributeTypes(ctx), diags),
		"browser_icon":                        customizationBrowserIconToState(sent.BrowserIcon, got.BrowserIcon, gen.BrowserIconValue{}.AttributeTypes(ctx), diags),
		"built_in_dns_client":                 customizationActionToState(sent.BuiltInDnsClient, got.BuiltInDnsClient, gen.BuiltInDnsClientValue{}.AttributeTypes(ctx), diags),
		"cached_session_duration":             customizationCachedSessionDurationToState(sent.CachedSessionDuration, got.CachedSessionDuration, gen.CachedSessionDurationValue{}.AttributeTypes(ctx), diags),
		"company_logo":                        customizationCompanyLogoToState(sent.CompanyLogo, got.CompanyLogo, gen.CompanyLogoValue{}.AttributeTypes(ctx), diags),
		"company_name":                        customizationCompanyNameToState(sent.CompanyName, got.CompanyName, gen.CompanyNameValue{}.AttributeTypes(ctx), diags),
		"custom_browser_preferences":          customizationCustomBrowserPreferencesToState(sent.CustomBrowserPreferences, got.CustomBrowserPreferences, gen.CustomBrowserPreferencesValue{}.AttributeTypes(ctx), diags),
		"custom_http_header":                  customizationCustomHttpHeaderToState(sent.CustomHttpHeader, got.CustomHttpHeader, gen.CustomHttpHeaderValue{}.AttributeTypes(ctx), diags),
		"custom_notice":                       customizationCustomNoticeToState(sent.CustomNotice, got.CustomNotice, gen.CustomNoticeValue{}.AttributeTypes(ctx), diags),
		"custom_profile_preferences":          customizationCustomProfilePreferencesToState(sent.CustomProfilePreferences, got.CustomProfilePreferences, gen.CustomProfilePreferencesValue{}.AttributeTypes(ctx), diags),
		"default_ai_provider":                 customizationDefaultAiProviderToState(sent.DefaultAiProvider, got.DefaultAiProvider, gen.DefaultAiProviderValue{}.AttributeTypes(ctx), diags),
		"default_search_provider":             customizationDefaultSearchProviderToState(sent.DefaultSearchProvider, got.DefaultSearchProvider, gen.DefaultSearchProviderValue{}.AttributeTypes(ctx), diags),
		"desktop_sharing":                     customizationActionToState(sent.DesktopSharing, got.DesktopSharing, gen.DesktopSharingValue{}.AttributeTypes(ctx), diags),
		"force_page_refresh_on_policy_update": customizationActionToState(sent.ForcePageRefreshOnPolicyUpdate, got.ForcePageRefreshOnPolicyUpdate, gen.ForcePageRefreshOnPolicyUpdateValue{}.AttributeTypes(ctx), diags),
		"history_collection":                  customizationActionToState(sent.HistoryCollection, got.HistoryCollection, gen.HistoryCollectionValue{}.AttributeTypes(ctx), diags),
		"home_page":                           customizationHomePageToState(sent.HomePage, got.HomePage, gen.HomePageValue{}.AttributeTypes(ctx), diags),
		"identity_provider_synced_shortcuts":  customizationIdentityProviderSyncedShortcutsToState(sent.IdentityProviderSyncedShortcuts, got.IdentityProviderSyncedShortcuts, gen.IdentityProviderSyncedShortcutsValue{}.AttributeTypes(ctx), diags),
		"incognito":                           customizationActionToState(sent.Incognito, got.Incognito, gen.IncognitoValue{}.AttributeTypes(ctx), diags),
		"microsoft_auto_sso":                  customizationActionToState(sent.MicrosoftAutoSso, got.MicrosoftAutoSso, gen.MicrosoftAutoSsoValue{}.AttributeTypes(ctx), diags),
		"new_tab_page":                        customizationNewTabPageToState(sent.NewTabPage, got.NewTabPage, gen.NewTabPageValue{}.AttributeTypes(ctx), diags),
		"on_browser_startup":                  customizationOnBrowserStartupToState(sent.OnBrowserStartup, got.OnBrowserStartup, gen.OnBrowserStartupValue{}.AttributeTypes(ctx), diags),
		"page_translation_google_translate":   customizationActionToState(sent.PageTranslationGoogleTranslate, got.PageTranslationGoogleTranslate, gen.PageTranslationGoogleTranslateValue{}.AttributeTypes(ctx), diags),
		"profile_sync":                        customizationProfileSyncToState(sent.ProfileSync, got.ProfileSync, gen.ProfileSyncValue{}.AttributeTypes(ctx), diags),
		"proxy_auto_configuration_pac_file":   customizationProxyAutoConfigurationPacFileToState(sent.ProxyAutoConfigurationPacFile, got.ProxyAutoConfigurationPacFile, gen.ProxyAutoConfigurationPacFileValue{}.AttributeTypes(ctx), diags),
		"real_user_monitoring":                customizationActionToState(sent.RealUserMonitoring, got.RealUserMonitoring, gen.RealUserMonitoringValue{}.AttributeTypes(ctx), diags),
		"report_an_issue":                     customizationActionToState(sent.ReportAnIssue, got.ReportAnIssue, gen.ReportAnIssueValue{}.AttributeTypes(ctx), diags),
		"search_suggestions":                  customizationActionToState(sent.SearchSuggestions, got.SearchSuggestions, gen.SearchSuggestionsValue{}.AttributeTypes(ctx), diags),
		"suggest_default_browser":             customizationActionToState(sent.SuggestDefaultBrowser, got.SuggestDefaultBrowser, gen.SuggestDefaultBrowserValue{}.AttributeTypes(ctx), diags),
		"theme_color":                         customizationThemeColorToState(sent.ThemeColor, got.ThemeColor, gen.ThemeColorValue{}.AttributeTypes(ctx), diags),
		"traffic_flow":                        customizationActionToState(sent.TrafficFlow, got.TrafficFlow, gen.TrafficFlowValue{}.AttributeTypes(ctx), diags),
		"user_agent":                          customizationUserAgentToState(sent.UserAgent, got.UserAgent, gen.UserAgentValue{}.AttributeTypes(ctx), diags),
	}

	controlTypes := gen.ControlsValue{}.AttributeTypes(ctx)
	for name, t := range controlTypes {
		if _, done := attrs[name]; done {
			continue
		}
		ot, ok := t.(basetypes.ObjectType)
		if !ok {
			diags.AddError("Error reading Customization Rule", "controls."+name+" is not an object type")
			continue
		}
		attrs[name] = types.ObjectNull(ot.AttrTypes)
	}

	v, d := gen.NewControlsValue(controlTypes, attrs)
	diags.Append(d...)
	return v
}

// rejectUnsupportedCustomizationControls fails loudly for the 16 controls whose
// conversions are not written yet, so a configured block is never silently
// dropped from the payload. Each is removed as it is implemented.
func rejectUnsupportedCustomizationControls(c gen.ControlsValue, diags *diag.Diagnostics) {
	var unsupported []string

	if !c.AdminMessages.IsNull() && !c.AdminMessages.IsUnknown() {
		unsupported = append(unsupported, "admin_messages")
	}
	if !c.AiAssistant.IsNull() && !c.AiAssistant.IsUnknown() {
		unsupported = append(unsupported, "ai_assistant")
	}
	if !c.AutoLaunchExternalApplications.IsNull() && !c.AutoLaunchExternalApplications.IsUnknown() {
		unsupported = append(unsupported, "auto_launch_external_applications")
	}
	if !c.AutomaticClientCertificateSelection.IsNull() && !c.AutomaticClientCertificateSelection.IsUnknown() {
		unsupported = append(unsupported, "automatic_client_certificate_selection")
	}
	if !c.CustomTexts.IsNull() && !c.CustomTexts.IsUnknown() {
		unsupported = append(unsupported, "custom_texts")
	}
	if !c.DeploymentUpgrade.IsNull() && !c.DeploymentUpgrade.IsUnknown() {
		unsupported = append(unsupported, "deployment_upgrade")
	}
	if !c.EnterpriseBrowserPolicies.IsNull() && !c.EnterpriseBrowserPolicies.IsUnknown() {
		unsupported = append(unsupported, "enterprise_browser_policies")
	}
	if !c.ExtensionForceInstall.IsNull() && !c.ExtensionForceInstall.IsUnknown() {
		unsupported = append(unsupported, "extension_force_install")
	}
	if !c.InternalNetworkDetection.IsNull() && !c.InternalNetworkDetection.IsUnknown() {
		unsupported = append(unsupported, "internal_network_detection")
	}
	if !c.ManagedShortcuts.IsNull() && !c.ManagedShortcuts.IsUnknown() {
		unsupported = append(unsupported, "managed_shortcuts")
	}
	if !c.OnboardingWizard.IsNull() && !c.OnboardingWizard.IsUnknown() {
		unsupported = append(unsupported, "onboarding_wizard")
	}
	if !c.PrismaBrowserDesktopExtender.IsNull() && !c.PrismaBrowserDesktopExtender.IsUnknown() {
		unsupported = append(unsupported, "prisma_browser_desktop_extender")
	}
	if !c.RequestDesktopMobileSite.IsNull() && !c.RequestDesktopMobileSite.IsUnknown() {
		unsupported = append(unsupported, "request_desktop_mobile_site")
	}
	if !c.SearchEngineContentFiltering.IsNull() && !c.SearchEngineContentFiltering.IsUnknown() {
		unsupported = append(unsupported, "search_engine_content_filtering")
	}
	if !c.Sidebar.IsNull() && !c.Sidebar.IsUnknown() {
		unsupported = append(unsupported, "sidebar")
	}
	if !c.WebAppForceList.IsNull() && !c.WebAppForceList.IsUnknown() {
		unsupported = append(unsupported, "web_app_force_list")
	}

	if len(unsupported) > 0 {
		diags.AddAttributeError(
			path.Root("controls"),
			"Control Not Yet Supported",
			"pb_customization_rule cannot yet translate these controls into an API "+
				"payload: "+strings.Join(unsupported, ", ")+". See KNOWN_ISSUES.md.",
		)
	}
}
