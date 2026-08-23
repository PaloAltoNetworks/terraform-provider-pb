// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
)

// rejectUnsupportedCustomizationControls fails loudly for the 36 controls
// whose conversions are not written yet, so a configured block is never silently
// dropped from the payload. Each is removed from this list as it is implemented.
func rejectUnsupportedCustomizationControls(ctx context.Context, c gen.ControlsValue, diags *diag.Diagnostics) {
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
	if !c.BackgroundImage.IsNull() && !c.BackgroundImage.IsUnknown() {
		unsupported = append(unsupported, "background_image")
	}
	if !c.BrandColor.IsNull() && !c.BrandColor.IsUnknown() {
		unsupported = append(unsupported, "brand_color")
	}
	if !c.BrowserIcon.IsNull() && !c.BrowserIcon.IsUnknown() {
		unsupported = append(unsupported, "browser_icon")
	}
	if !c.CachedSessionDuration.IsNull() && !c.CachedSessionDuration.IsUnknown() {
		unsupported = append(unsupported, "cached_session_duration")
	}
	if !c.CompanyLogo.IsNull() && !c.CompanyLogo.IsUnknown() {
		unsupported = append(unsupported, "company_logo")
	}
	if !c.CompanyName.IsNull() && !c.CompanyName.IsUnknown() {
		unsupported = append(unsupported, "company_name")
	}
	if !c.CustomBrowserPreferences.IsNull() && !c.CustomBrowserPreferences.IsUnknown() {
		unsupported = append(unsupported, "custom_browser_preferences")
	}
	if !c.CustomHttpHeader.IsNull() && !c.CustomHttpHeader.IsUnknown() {
		unsupported = append(unsupported, "custom_http_header")
	}
	if !c.CustomNotice.IsNull() && !c.CustomNotice.IsUnknown() {
		unsupported = append(unsupported, "custom_notice")
	}
	if !c.CustomProfilePreferences.IsNull() && !c.CustomProfilePreferences.IsUnknown() {
		unsupported = append(unsupported, "custom_profile_preferences")
	}
	if !c.CustomTexts.IsNull() && !c.CustomTexts.IsUnknown() {
		unsupported = append(unsupported, "custom_texts")
	}
	if !c.DefaultAiProvider.IsNull() && !c.DefaultAiProvider.IsUnknown() {
		unsupported = append(unsupported, "default_ai_provider")
	}
	if !c.DefaultSearchProvider.IsNull() && !c.DefaultSearchProvider.IsUnknown() {
		unsupported = append(unsupported, "default_search_provider")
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
	if !c.HomePage.IsNull() && !c.HomePage.IsUnknown() {
		unsupported = append(unsupported, "home_page")
	}
	if !c.IdentityProviderSyncedShortcuts.IsNull() && !c.IdentityProviderSyncedShortcuts.IsUnknown() {
		unsupported = append(unsupported, "identity_provider_synced_shortcuts")
	}
	if !c.InternalNetworkDetection.IsNull() && !c.InternalNetworkDetection.IsUnknown() {
		unsupported = append(unsupported, "internal_network_detection")
	}
	if !c.ManagedShortcuts.IsNull() && !c.ManagedShortcuts.IsUnknown() {
		unsupported = append(unsupported, "managed_shortcuts")
	}
	if !c.NewTabPage.IsNull() && !c.NewTabPage.IsUnknown() {
		unsupported = append(unsupported, "new_tab_page")
	}
	if !c.OnBrowserStartup.IsNull() && !c.OnBrowserStartup.IsUnknown() {
		unsupported = append(unsupported, "on_browser_startup")
	}
	if !c.OnboardingWizard.IsNull() && !c.OnboardingWizard.IsUnknown() {
		unsupported = append(unsupported, "onboarding_wizard")
	}
	if !c.PrismaBrowserDesktopExtender.IsNull() && !c.PrismaBrowserDesktopExtender.IsUnknown() {
		unsupported = append(unsupported, "prisma_browser_desktop_extender")
	}
	if !c.ProfileSync.IsNull() && !c.ProfileSync.IsUnknown() {
		unsupported = append(unsupported, "profile_sync")
	}
	if !c.ProxyAutoConfigurationPacFile.IsNull() && !c.ProxyAutoConfigurationPacFile.IsUnknown() {
		unsupported = append(unsupported, "proxy_auto_configuration_pac_file")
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
	if !c.ThemeColor.IsNull() && !c.ThemeColor.IsUnknown() {
		unsupported = append(unsupported, "theme_color")
	}
	if !c.UserAgent.IsNull() && !c.UserAgent.IsUnknown() {
		unsupported = append(unsupported, "user_agent")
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
	_ = ctx
}
