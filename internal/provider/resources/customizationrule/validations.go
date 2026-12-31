// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_customization_rule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

// Runs offline, before Configure, so nothing here may call the API.
// An unknown value is never a violation: it may still resolve to a valid one.
// Attributes are read through their generated types, so a renamed attribute fails to compile,
// and a value that does not match its generated type is reported, never skipped.

// ValidateConfig reads the configuration only and never alters the plan.
func (r *Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config gen.CustomizationRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scope, scopeD := config.Scope.ToObjectValue(ctx)
	resp.Diagnostics.Append(scopeD...)
	if !scopeD.HasError() {
		shared.ValidateScope(ctx, scope, &resp.Diagnostics)
	}

	controls, d := config.Controls.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if !d.HasError() {
		validateControls(ctx, controls, &resp.Diagnostics)
		if !scopeD.HasError() {
			validateHistoryCollectionScope(ctx, controls, scope, &resp.Diagnostics)
		}
	}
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

	validateAdminMessages(ctx, controls.AdminMessages, diags)
	validateSidebar(ctx, controls.Sidebar, diags)
	validateAutoLaunchExternalApplications(ctx, controls.AutoLaunchExternalApplications, diags)
	validateAutomaticClientCertificateSelection(ctx, controls.AutomaticClientCertificateSelection, diags)
	validateBackgroundImage(ctx, controls.BackgroundImage, diags)
	validateBrandColor(ctx, controls.BrandColor, diags)
	validateBrowserIcon(ctx, controls.BrowserIcon, diags)
	validateCompanyLogo(ctx, controls.CompanyLogo, diags)
	validateCompanyName(ctx, controls.CompanyName, diags)
	validateCustomBrowserPreferences(ctx, controls.CustomBrowserPreferences, diags)
	validateCustomProfilePreferences(ctx, controls.CustomProfilePreferences, diags)
	validateCustomNotice(ctx, controls.CustomNotice, diags)
	validateCustomTexts(ctx, controls.CustomTexts, diags)
	validateDefaultSearchProvider(ctx, controls.DefaultSearchProvider, diags)
	validateDeploymentUpgrade(ctx, controls.DeploymentUpgrade, diags)
	validateEnterpriseBrowserPolicies(ctx, controls.EnterpriseBrowserPolicies, diags)
	validateExtensionForceInstall(ctx, controls.ExtensionForceInstall, diags)
	validateHomePage(ctx, controls.HomePage, diags)
	validateIdentityProviderSyncedShortcuts(ctx, controls.IdentityProviderSyncedShortcuts, diags)
	validateInternalNetworkDetection(ctx, controls.InternalNetworkDetection, diags)
	validateManagedShortcuts(ctx, controls.ManagedShortcuts, diags)
	validateNewTabPage(ctx, controls.NewTabPage, diags)
	validateOnBrowserStartup(ctx, controls.OnBrowserStartup, diags)
	validateOnboardingWizard(ctx, controls.OnboardingWizard, diags)
	validateProfileSync(ctx, controls.ProfileSync, diags)
	validateProxyAutoConfigurationPacFile(ctx, controls.ProxyAutoConfigurationPacFile, diags)
	validateSearchEngineContentFiltering(ctx, controls.SearchEngineContentFiltering, diags)
	validateThemeColor(ctx, controls.ThemeColor, diags)
}

func validateAdminMessages(ctx context.Context, adminMessagesObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if adminMessagesObject.IsNull() || adminMessagesObject.IsUnknown() {
		return
	}
	adminMessages, d := gen.NewAdminMessagesValue(gen.AdminMessagesValue{}.AttributeTypes(ctx), adminMessagesObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("admin_messages")
	mode := adminMessages.Mode
	messages := adminMessages.Messages

	if mode.ValueString() == "enabled" && (messages.IsNull() || (!messages.IsUnknown() && len(messages.Elements()) == 0)) {
		diags.AddAttributeError(at.AtName("messages"), "Missing messages",
			"admin_messages.messages is required when mode = \"enabled\".")
	}
	if mode.ValueString() == "disabled" && !messages.IsNull() && !messages.IsUnknown() && len(messages.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("messages"), "Unused messages",
			"admin_messages.messages has no effect while mode = \"disabled\".")
	}

	if messages.IsNull() || messages.IsUnknown() {
		return
	}
	for i, element := range messages.Elements() {
		message, ok := element.(gen.MessagesValue)
		if !ok {
			diags.AddAttributeError(at.AtName("messages").AtListIndex(i), "Unexpected value type",
				fmt.Sprintf("admin_messages.messages[%d] is a %T, not a gen.MessagesValue. This is a bug in the provider.", i, element))
			continue
		}
		if message.IsNull() || message.IsUnknown() {
			continue
		}
		externalLink := message.ExternalLink
		externalLinkName := message.ExternalLinkName

		// external_link names the link and external_link_name labels it; one without the other renders nothing.
		if !externalLink.IsUnknown() && !externalLinkName.IsUnknown() && externalLink.IsNull() != externalLinkName.IsNull() {
			diags.AddAttributeError(at.AtName("messages").AtListIndex(i), "Incomplete external link",
				"admin_messages.messages["+strconv.Itoa(i)+"] sets one of external_link and "+
					"external_link_name. Set both, or neither.")
		}
	}
}

func validateSidebar(ctx context.Context, sidebarObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if sidebarObject.IsNull() || sidebarObject.IsUnknown() {
		return
	}
	sidebar, d := gen.NewSidebarValue(gen.SidebarValue{}.AttributeTypes(ctx), sidebarObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("sidebar")
	action := sidebar.Action
	shortcuts := sidebar.Shortcuts_

	if action.ValueString() == "disable" && !shortcuts.IsNull() && !shortcuts.IsUnknown() && len(shortcuts.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("shortcuts"), "Unused shortcuts",
			"sidebar.shortcuts has no effect while action = \"disable\".")
	}
}

// The spec requires protocol and allowed_origins on every rule, which the schema cannot under an optional parent.
func validateAutoLaunchExternalApplications(ctx context.Context, autoLaunchObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if autoLaunchObject.IsNull() || autoLaunchObject.IsUnknown() {
		return
	}
	autoLaunch, d := gen.NewAutoLaunchExternalApplicationsValue(gen.AutoLaunchExternalApplicationsValue{}.AttributeTypes(ctx), autoLaunchObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("auto_launch_external_applications")
	action := autoLaunch.Action
	rules := autoLaunch.Rules

	if action.ValueString() == "bypassPrompt" && (rules.IsNull() || (!rules.IsUnknown() && len(rules.Elements()) == 0)) {
		diags.AddAttributeError(at.AtName("rules"), "Missing rules",
			"auto_launch_external_applications.rules is required when action = \"bypassPrompt\".")
	}
	if action.ValueString() == "alwaysPromptUser" && !rules.IsNull() && !rules.IsUnknown() && len(rules.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("rules"), "Unused rules",
			"auto_launch_external_applications.rules has no effect while action = \"alwaysPromptUser\".")
	}

	if rules.IsNull() || rules.IsUnknown() {
		return
	}
	for i, element := range rules.Elements() {
		ruleAt := at.AtName("rules").AtListIndex(i)
		label := "auto_launch_external_applications.rules[" + strconv.Itoa(i) + "]"
		rule, ok := element.(gen.RulesValue)
		if !ok {
			diags.AddAttributeError(ruleAt, "Unexpected value type",
				fmt.Sprintf("%s is a %T, not a gen.RulesValue. This is a bug in the provider.", label, element))
			continue
		}
		if rule.IsNull() || rule.IsUnknown() {
			continue
		}
		protocol := rule.Protocol
		allowedOrigins := rule.AllowedOrigins

		if protocol.IsNull() {
			diags.AddAttributeError(ruleAt.AtName("protocol"), "Missing protocol",
				label+".protocol is required.")
		}
		if allowedOrigins.IsNull() {
			diags.AddAttributeError(ruleAt.AtName("allowed_origins"), "Missing allowed origins",
				label+".allowed_origins is required.")
		} else if !allowedOrigins.IsUnknown() && len(allowedOrigins.Elements()) == 0 {
			diags.AddAttributeError(ruleAt.AtName("allowed_origins"), "Missing allowed origins",
				label+".allowed_origins must list at least one origin.")
		}
	}
}

func validateAutomaticClientCertificateSelection(ctx context.Context, certificateSelectionObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if certificateSelectionObject.IsNull() || certificateSelectionObject.IsUnknown() {
		return
	}
	certificateSelection, d := gen.NewAutomaticClientCertificateSelectionValue(gen.AutomaticClientCertificateSelectionValue{}.AttributeTypes(ctx), certificateSelectionObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("automatic_client_certificate_selection")
	action := certificateSelection.Action
	rules := certificateSelection.Rules_

	if action.ValueString() == "enable" && (rules.IsNull() || (!rules.IsUnknown() && len(rules.Elements()) == 0)) {
		diags.AddAttributeError(at.AtName("rules"), "Missing rules",
			"automatic_client_certificate_selection.rules is required when action = \"enable\".")
	}
	if action.ValueString() == "disable" && !rules.IsNull() && !rules.IsUnknown() && len(rules.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("rules"), "Unused rules",
			"automatic_client_certificate_selection.rules has no effect while action = \"disable\".")
	}

	if rules.IsNull() || rules.IsUnknown() {
		return
	}
	for i, element := range rules.Elements() {
		label := "automatic_client_certificate_selection.rules[" + strconv.Itoa(i) + "]"
		rule, ok := element.(gen.Rules_Value)
		if !ok {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i), "Unexpected value type",
				fmt.Sprintf("%s is a %T, not a gen.Rules_Value. This is a bug in the provider.", label, element))
			continue
		}
		if rule.IsNull() || rule.IsUnknown() {
			continue
		}
		urlPatterns := rule.UrlPatterns
		filterObject := rule.Filter

		// An empty url_patterns is caught by the schema's own size validator.
		if urlPatterns.IsNull() {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i).AtName("url_patterns"),
				"Missing URL patterns", label+".url_patterns is required.")
		}
		if filterObject.IsNull() {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i).AtName("filter"),
				"Missing certificate filter", label+".filter is required.")
			continue
		}
		if filterObject.IsUnknown() {
			continue
		}
		filter, d := gen.NewFilterValue(gen.FilterValue{}.AttributeTypes(ctx), filterObject.Attributes())
		diags.Append(d...)
		if d.HasError() {
			continue
		}
		if filter.Issuer.IsNull() && filter.Subject.IsNull() {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i).AtName("filter"),
				"Empty certificate filter",
				"automatic_client_certificate_selection.rules["+strconv.Itoa(i)+"].filter matches "+
					"nothing: set at least one of issuer or subject.")
		}
	}
}

func validateBackgroundImage(ctx context.Context, backgroundImageObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if backgroundImageObject.IsNull() || backgroundImageObject.IsUnknown() {
		return
	}
	backgroundImage, d := gen.NewBackgroundImageValue(gen.BackgroundImageValue{}.AttributeTypes(ctx), backgroundImageObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("background_image")
	mode := backgroundImage.Mode
	pageMode := backgroundImage.PageMode
	backgroundImageID := backgroundImage.BackgroundImageId
	backgroundColor := backgroundImage.BackgroundColor
	filterMode := backgroundImage.BackgroundImageFilterMode
	filterColor := backgroundImage.BackgroundImageFilterColor
	filterOpacity := backgroundImage.BackgroundImageFilterOpacity

	if mode.ValueString() == "defaultBackground" {
		if !pageMode.IsNull() && !pageMode.IsUnknown() {
			diags.AddAttributeError(at.AtName("page_mode"), "Unused background setting",
				"background_image.page_mode has no effect while mode = \"defaultBackground\".")
		}
		if !backgroundImageID.IsNull() && !backgroundImageID.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_id"), "Unused background setting",
				"background_image.background_image_id has no effect while mode = \"defaultBackground\".")
		}
		if !backgroundColor.IsNull() && !backgroundColor.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_color"), "Unused background setting",
				"background_image.background_color has no effect while mode = \"defaultBackground\".")
		}
		if !filterMode.IsNull() && !filterMode.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_filter_mode"), "Unused background setting",
				"background_image.background_image_filter_mode has no effect while mode = \"defaultBackground\".")
		}
		if !filterColor.IsNull() && !filterColor.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_filter_color"), "Unused background setting",
				"background_image.background_image_filter_color has no effect while mode = \"defaultBackground\".")
		}
		if !filterOpacity.IsNull() && !filterOpacity.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_filter_opacity"), "Unused background setting",
				"background_image.background_image_filter_opacity has no effect while mode = \"defaultBackground\".")
		}
	}

	if mode.ValueString() == "setImage" {
		if !backgroundColor.IsNull() && !backgroundColor.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_color"), "Unused background setting",
				"background_image.background_color has no effect while mode = \"setImage\".")
		}
		if backgroundImageID.IsNull() {
			diags.AddAttributeError(at.AtName("background_image_id"), "Missing background setting",
				"background_image.background_image_id is required when mode = \"setImage\".")
		}
	}

	if mode.ValueString() == "setFillColor" {
		if !backgroundImageID.IsNull() && !backgroundImageID.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_id"), "Unused background setting",
				"background_image.background_image_id has no effect while mode = \"setFillColor\".")
		}
		if !filterMode.IsNull() && !filterMode.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_filter_mode"), "Unused background setting",
				"background_image.background_image_filter_mode has no effect while mode = \"setFillColor\".")
		}
		if !filterColor.IsNull() && !filterColor.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_filter_color"), "Unused background setting",
				"background_image.background_image_filter_color has no effect while mode = \"setFillColor\".")
		}
		if !filterOpacity.IsNull() && !filterOpacity.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_filter_opacity"), "Unused background setting",
				"background_image.background_image_filter_opacity has no effect while mode = \"setFillColor\".")
		}
		if backgroundColor.IsNull() {
			diags.AddAttributeError(at.AtName("background_color"), "Missing background setting",
				"background_image.background_color is required when mode = \"setFillColor\".")
		}
	}

	// The filter exists only for an image; the other modes already reported every filter field above.
	if !mode.IsNull() && !mode.IsUnknown() && mode.ValueString() != "setImage" {
		return
	}

	if filterMode.ValueString() == "custom" {
		if filterColor.IsNull() {
			diags.AddAttributeError(at.AtName("background_image_filter_color"), "Missing filter setting",
				"background_image.background_image_filter_color is required when background_image_filter_mode = \"custom\".")
		}
		if filterOpacity.IsNull() {
			diags.AddAttributeError(at.AtName("background_image_filter_opacity"), "Missing filter setting",
				"background_image.background_image_filter_opacity is required when background_image_filter_mode = \"custom\".")
		}
	}

	if filterMode.ValueString() == "default" || filterMode.IsNull() {
		if !filterColor.IsNull() && !filterColor.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_filter_color"), "Unused filter setting",
				"background_image.background_image_filter_color applies only when background_image_filter_mode = "+
					"\"custom\".")
		}
		if !filterOpacity.IsNull() && !filterOpacity.IsUnknown() {
			diags.AddAttributeError(at.AtName("background_image_filter_opacity"), "Unused filter setting",
				"background_image.background_image_filter_opacity applies only when background_image_filter_mode = "+
					"\"custom\".")
		}
	}
}

func validateBrandColor(ctx context.Context, brandColorObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if brandColorObject.IsNull() || brandColorObject.IsUnknown() {
		return
	}
	brandColor, d := gen.NewBrandColorValue(gen.BrandColorValue{}.AttributeTypes(ctx), brandColorObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("brand_color")
	mode := brandColor.Mode
	color := brandColor.Color

	if mode.ValueString() == "custom" && color.IsNull() {
		diags.AddAttributeError(at.AtName("color"), "Missing color",
			"brand_color.color is required when mode = \"custom\".")
	}
	if mode.ValueString() == "default" && !color.IsNull() && !color.IsUnknown() {
		diags.AddAttributeError(at.AtName("color"), "Unused color",
			"brand_color.color has no effect while mode = \"default\".")
	}
}

func validateBrowserIcon(ctx context.Context, browserIconObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if browserIconObject.IsNull() || browserIconObject.IsUnknown() {
		return
	}
	browserIcon, d := gen.NewBrowserIconValue(gen.BrowserIconValue{}.AttributeTypes(ctx), browserIconObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("browser_icon")
	mode := browserIcon.Mode
	browserIconID := browserIcon.BrowserIconId

	if mode.ValueString() == "setBrowserIcon" && browserIconID.IsNull() {
		diags.AddAttributeError(at.AtName("browser_icon_id"), "Missing browser_icon_id",
			"browser_icon.browser_icon_id is required when mode = \"setBrowserIcon\".")
	}
	if mode.ValueString() == "usePrismaBrowserIcon" && !browserIconID.IsNull() && !browserIconID.IsUnknown() {
		diags.AddAttributeError(at.AtName("browser_icon_id"), "Unused browser_icon_id",
			"browser_icon.browser_icon_id has no effect while mode = \"usePrismaBrowserIcon\".")
	}
}

func validateCompanyLogo(ctx context.Context, companyLogoObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if companyLogoObject.IsNull() || companyLogoObject.IsUnknown() {
		return
	}
	companyLogo, d := gen.NewCompanyLogoValue(gen.CompanyLogoValue{}.AttributeTypes(ctx), companyLogoObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("company_logo")
	mode := companyLogo.Mode
	companyLogoID := companyLogo.CompanyLogoId

	if mode.ValueString() == "setCompanyLogo" && companyLogoID.IsNull() {
		diags.AddAttributeError(at.AtName("company_logo_id"), "Missing company_logo_id",
			"company_logo.company_logo_id is required when mode = \"setCompanyLogo\".")
	}
	if mode.ValueString() == "noCompanyLogo" && !companyLogoID.IsNull() && !companyLogoID.IsUnknown() {
		diags.AddAttributeError(at.AtName("company_logo_id"), "Unused company_logo_id",
			"company_logo.company_logo_id has no effect while mode = \"noCompanyLogo\".")
	}

	if companyLogo.DarkModeLogo.IsNull() || companyLogo.DarkModeLogo.IsUnknown() {
		return
	}
	darkModeLogo, d := gen.NewDarkModeLogoValue(gen.DarkModeLogoValue{}.AttributeTypes(ctx), companyLogo.DarkModeLogo.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	darkAt := at.AtName("dark_mode_logo")
	darkMode := darkModeLogo.Mode
	darkLogoID := darkModeLogo.CompanyLogoId

	if darkMode.ValueString() == "uploadDarkLogo" && darkLogoID.IsNull() {
		diags.AddAttributeError(darkAt.AtName("company_logo_id"), "Missing dark_mode_logo.company_logo_id",
			"company_logo.dark_mode_logo.company_logo_id is required when mode = \"uploadDarkLogo\".")
	}
	if (darkMode.ValueString() == "invertDefaultLogo" || darkMode.ValueString() == "useDefaultLogo") &&
		!darkLogoID.IsNull() && !darkLogoID.IsUnknown() {
		diags.AddAttributeError(darkAt.AtName("company_logo_id"), "Unused dark_mode_logo.company_logo_id",
			"company_logo.dark_mode_logo.company_logo_id is only allowed when mode = \"uploadDarkLogo\".")
	}
}

func validateCompanyName(ctx context.Context, companyNameObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if companyNameObject.IsNull() || companyNameObject.IsUnknown() {
		return
	}
	companyName, d := gen.NewCompanyNameValue(gen.CompanyNameValue{}.AttributeTypes(ctx), companyNameObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("company_name")
	mode := companyName.Mode
	name := companyName.Name

	if mode.ValueString() == "setName" && name.IsNull() {
		diags.AddAttributeError(at.AtName("name"), "Missing name",
			"company_name.name is required when mode = \"setName\".")
	}
	if mode.ValueString() == "noName" && !name.IsNull() && !name.IsUnknown() {
		diags.AddAttributeError(at.AtName("name"), "Unused name",
			"company_name.name has no effect while mode = \"noName\".")
	}
}

func validateCustomBrowserPreferences(ctx context.Context, preferencesObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if preferencesObject.IsNull() || preferencesObject.IsUnknown() {
		return
	}
	customBrowserPreferences, d := gen.NewCustomBrowserPreferencesValue(gen.CustomBrowserPreferencesValue{}.AttributeTypes(ctx), preferencesObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("custom_browser_preferences")
	mode := customBrowserPreferences.Mode
	preferences := customBrowserPreferences.Preferences

	if mode.ValueString() == "enabled" && preferences.IsNull() {
		diags.AddAttributeError(at.AtName("preferences"), "Missing preferences",
			"custom_browser_preferences.preferences is required when mode = \"enabled\".")
	}
	if mode.ValueString() == "disabled" && !preferences.IsNull() && !preferences.IsUnknown() {
		diags.AddAttributeError(at.AtName("preferences"), "Unused preferences",
			"custom_browser_preferences.preferences has no effect while mode = \"disabled\".")
	}

	if preferences.ValueString() == "" {
		return
	}
	// Decoded into any: null unmarshals into a map without error.
	var parsed any
	err := json.Unmarshal([]byte(preferences.ValueString()), &parsed)
	_, isObject := parsed.(map[string]any)
	if err != nil || !isObject {
		diags.AddAttributeError(at.AtName("preferences"), "Invalid preferences",
			"custom_browser_preferences.preferences must be a JSON object.")
	}
}

func validateCustomProfilePreferences(ctx context.Context, preferencesObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if preferencesObject.IsNull() || preferencesObject.IsUnknown() {
		return
	}
	customProfilePreferences, d := gen.NewCustomProfilePreferencesValue(gen.CustomProfilePreferencesValue{}.AttributeTypes(ctx), preferencesObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("custom_profile_preferences")
	mode := customProfilePreferences.Mode
	preferences := customProfilePreferences.Preferences

	if mode.ValueString() == "enabled" && preferences.IsNull() {
		diags.AddAttributeError(at.AtName("preferences"), "Missing preferences",
			"custom_profile_preferences.preferences is required when mode = \"enabled\".")
	}
	if mode.ValueString() == "disabled" && !preferences.IsNull() && !preferences.IsUnknown() {
		diags.AddAttributeError(at.AtName("preferences"), "Unused preferences",
			"custom_profile_preferences.preferences has no effect while mode = \"disabled\".")
	}

	if preferences.ValueString() == "" {
		return
	}
	// Decoded into any: null unmarshals into a map without error.
	var parsed any
	err := json.Unmarshal([]byte(preferences.ValueString()), &parsed)
	_, isObject := parsed.(map[string]any)
	if err != nil || !isObject {
		diags.AddAttributeError(at.AtName("preferences"), "Invalid preferences",
			"custom_profile_preferences.preferences must be a JSON object.")
	}
}

func validateCustomNotice(ctx context.Context, customNoticeObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if customNoticeObject.IsNull() || customNoticeObject.IsUnknown() {
		return
	}
	customNotice, d := gen.NewCustomNoticeValue(gen.CustomNoticeValue{}.AttributeTypes(ctx), customNoticeObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("custom_notice")
	action := customNotice.Action
	frequency := customNotice.Frequency
	title := customNotice.Title
	description := customNotice.Description

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() == "showNotice" {
		if frequency.IsNull() {
			diags.AddAttributeError(at.AtName("frequency"), "Missing notice setting",
				"custom_notice.frequency is required when action = \"showNotice\".")
		}
		if title.IsNull() {
			diags.AddAttributeError(at.AtName("title"), "Missing notice setting",
				"custom_notice.title is required when action = \"showNotice\".")
		}
		if description.IsNull() {
			diags.AddAttributeError(at.AtName("description"), "Missing notice setting",
				"custom_notice.description is required when action = \"showNotice\".")
		}
		return
	}

	if !frequency.IsNull() && !frequency.IsUnknown() {
		diags.AddAttributeError(at.AtName("frequency"), "Unused notice setting",
			"custom_notice.frequency has no effect while action = "+strconv.Quote(action.ValueString())+".")
	}
	if !title.IsNull() && !title.IsUnknown() {
		diags.AddAttributeError(at.AtName("title"), "Unused notice setting",
			"custom_notice.title has no effect while action = "+strconv.Quote(action.ValueString())+".")
	}
	if !description.IsNull() && !description.IsUnknown() {
		diags.AddAttributeError(at.AtName("description"), "Unused notice setting",
			"custom_notice.description has no effect while action = "+strconv.Quote(action.ValueString())+".")
	}
}

func validateCustomTexts(ctx context.Context, customTextsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if customTextsObject.IsNull() || customTextsObject.IsUnknown() {
		return
	}
	customTexts, d := gen.NewCustomTextsValue(gen.CustomTextsValue{}.AttributeTypes(ctx), customTextsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("custom_texts")
	mode := customTexts.Mode
	overrides := customTexts.Overrides

	if mode.ValueString() == "customizeTexts" && (overrides.IsNull() || (!overrides.IsUnknown() && len(overrides.Elements()) == 0)) {
		diags.AddAttributeError(at.AtName("overrides"), "Missing overrides",
			"custom_texts.overrides is required when mode = \"customizeTexts\".")
	}
	if mode.ValueString() == "useDefaultTexts" && !overrides.IsNull() && !overrides.IsUnknown() && len(overrides.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("overrides"), "Unused overrides",
			"custom_texts.overrides has no effect while mode = \"useDefaultTexts\".")
	}

	if overrides.IsNull() || overrides.IsUnknown() {
		return
	}
	firstIndexOfTrigger := map[string]int{}
	for i, element := range overrides.Elements() {
		override, ok := element.(gen.OverridesValue)
		if !ok {
			diags.AddAttributeError(at.AtName("overrides").AtListIndex(i), "Unexpected value type",
				fmt.Sprintf("custom_texts.overrides[%d] is a %T, not a gen.OverridesValue. This is a bug in the provider.", i, element))
			continue
		}
		if override.IsNull() || override.IsUnknown() {
			continue
		}
		title := override.Title
		description := override.Description
		link := override.Link
		trigger := override.Trigger

		if title.IsNull() && description.IsNull() && link.IsNull() {
			diags.AddAttributeError(at.AtName("overrides").AtListIndex(i), "Empty override",
				"custom_texts.overrides["+strconv.Itoa(i)+"] changes nothing: set at least one of "+
					"title, description or link.")
		}

		if trigger.IsNull() || trigger.IsUnknown() {
			continue
		}
		if first, duplicate := firstIndexOfTrigger[trigger.ValueString()]; duplicate {
			diags.AddAttributeError(at.AtName("overrides").AtListIndex(i).AtName("trigger"),
				"Duplicate trigger",
				"custom_texts.overrides["+strconv.Itoa(i)+"] repeats trigger "+strconv.Quote(trigger.ValueString())+
					", already set at index "+strconv.Itoa(first)+".")
			continue
		}
		firstIndexOfTrigger[trigger.ValueString()] = i
	}
}

func validateDefaultSearchProvider(ctx context.Context, searchProviderObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if searchProviderObject.IsNull() || searchProviderObject.IsUnknown() {
		return
	}
	searchProvider, d := gen.NewDefaultSearchProviderValue(gen.DefaultSearchProviderValue{}.AttributeTypes(ctx), searchProviderObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("default_search_provider")
	action := searchProvider.Action
	provider := searchProvider.Provider
	providerName := searchProvider.ProviderName
	searchURL := searchProvider.SearchUrl
	recommended := searchProvider.Recommended

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() != "enable" {
		if !provider.IsNull() && !provider.IsUnknown() {
			diags.AddAttributeError(at.AtName("provider"), "Unused search setting",
				"default_search_provider.provider has no effect while action = "+strconv.Quote(action.ValueString())+".")
		}
		if !providerName.IsNull() && !providerName.IsUnknown() {
			diags.AddAttributeError(at.AtName("provider_name"), "Unused search setting",
				"default_search_provider.provider_name has no effect while action = "+strconv.Quote(action.ValueString())+".")
		}
		if !searchURL.IsNull() && !searchURL.IsUnknown() {
			diags.AddAttributeError(at.AtName("search_url"), "Unused search setting",
				"default_search_provider.search_url has no effect while action = "+strconv.Quote(action.ValueString())+".")
		}
		if !recommended.IsNull() && !recommended.IsUnknown() {
			diags.AddAttributeError(at.AtName("recommended"), "Unused search setting",
				"default_search_provider.recommended has no effect while action = "+strconv.Quote(action.ValueString())+".")
		}
		return
	}

	if provider.IsNull() {
		diags.AddAttributeError(at.AtName("provider"), "Missing provider",
			"default_search_provider.provider is required when action = \"enable\".")
		return
	}
	if provider.IsUnknown() {
		return
	}

	// provider_name and search_url describe a custom engine; a built-in one already has both.
	if provider.ValueString() == "Custom" {
		if providerName.IsNull() {
			diags.AddAttributeError(at.AtName("provider_name"), "Missing custom provider setting",
				"default_search_provider.provider_name is required when provider = \"Custom\".")
		}
		if searchURL.IsNull() {
			diags.AddAttributeError(at.AtName("search_url"), "Missing custom provider setting",
				"default_search_provider.search_url is required when provider = \"Custom\".")
		}
		return
	}
	if !providerName.IsNull() && !providerName.IsUnknown() {
		diags.AddAttributeError(at.AtName("provider_name"), "Unused custom provider setting",
			"default_search_provider.provider_name applies only when provider = \"Custom\"; it is "+
				strconv.Quote(provider.ValueString())+".")
	}
	if !searchURL.IsNull() && !searchURL.IsUnknown() {
		diags.AddAttributeError(at.AtName("search_url"), "Unused custom provider setting",
			"default_search_provider.search_url applies only when provider = \"Custom\"; it is "+
				strconv.Quote(provider.ValueString())+".")
	}
}

func validateDeploymentUpgrade(ctx context.Context, deploymentUpgradeObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if deploymentUpgradeObject.IsNull() || deploymentUpgradeObject.IsUnknown() {
		return
	}
	deploymentUpgrade, d := gen.NewDeploymentUpgradeValue(gen.DeploymentUpgradeValue{}.AttributeTypes(ctx), deploymentUpgradeObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("deployment_upgrade")
	mode := deploymentUpgrade.Mode
	versionUpdateDelayDays := deploymentUpgrade.VersionUpdateDelayDays
	majorReleaseDelayDays := deploymentUpgrade.MajorReleaseDelayDays
	patchDelayDays := deploymentUpgrade.PatchDelayDays
	gracePeriodHours := deploymentUpgrade.GracePeriodHours
	expediteCriticalSecurityUpdates := deploymentUpgrade.ExpediteCriticalSecurityUpdates
	pinnedVersions := deploymentUpgrade.PinnedVersions
	forceRollback := deploymentUpgrade.ForceRollback

	if mode.ValueString() == "default" {
		if !majorReleaseDelayDays.IsNull() && !majorReleaseDelayDays.IsUnknown() {
			diags.AddAttributeError(at.AtName("major_release_delay_days"), "Unused upgrade setting",
				"deployment_upgrade.major_release_delay_days has no effect while mode = \"default\".")
		}
		if !patchDelayDays.IsNull() && !patchDelayDays.IsUnknown() {
			diags.AddAttributeError(at.AtName("patch_delay_days"), "Unused upgrade setting",
				"deployment_upgrade.patch_delay_days has no effect while mode = \"default\".")
		}
		if !pinnedVersions.IsNull() && !pinnedVersions.IsUnknown() {
			diags.AddAttributeError(at.AtName("pinned_versions"), "Unused upgrade setting",
				"deployment_upgrade.pinned_versions has no effect while mode = \"default\".")
		}
		if !forceRollback.IsNull() && !forceRollback.IsUnknown() {
			diags.AddAttributeError(at.AtName("force_rollback"), "Unused upgrade setting",
				"deployment_upgrade.force_rollback has no effect while mode = \"default\".")
		}
	}

	if mode.ValueString() == "lts" {
		if !versionUpdateDelayDays.IsNull() && !versionUpdateDelayDays.IsUnknown() {
			diags.AddAttributeError(at.AtName("version_update_delay_days"), "Unused upgrade setting",
				"deployment_upgrade.version_update_delay_days has no effect while mode = \"lts\".")
		}
		if !pinnedVersions.IsNull() && !pinnedVersions.IsUnknown() {
			diags.AddAttributeError(at.AtName("pinned_versions"), "Unused upgrade setting",
				"deployment_upgrade.pinned_versions has no effect while mode = \"lts\".")
		}
		if !forceRollback.IsNull() && !forceRollback.IsUnknown() {
			diags.AddAttributeError(at.AtName("force_rollback"), "Unused upgrade setting",
				"deployment_upgrade.force_rollback has no effect while mode = \"lts\".")
		}
	}

	if mode.ValueString() == "pinned" {
		if !versionUpdateDelayDays.IsNull() && !versionUpdateDelayDays.IsUnknown() {
			diags.AddAttributeError(at.AtName("version_update_delay_days"), "Unused upgrade setting",
				"deployment_upgrade.version_update_delay_days has no effect while mode = \"pinned\".")
		}
		if !majorReleaseDelayDays.IsNull() && !majorReleaseDelayDays.IsUnknown() {
			diags.AddAttributeError(at.AtName("major_release_delay_days"), "Unused upgrade setting",
				"deployment_upgrade.major_release_delay_days has no effect while mode = \"pinned\".")
		}
		if !patchDelayDays.IsNull() && !patchDelayDays.IsUnknown() {
			diags.AddAttributeError(at.AtName("patch_delay_days"), "Unused upgrade setting",
				"deployment_upgrade.patch_delay_days has no effect while mode = \"pinned\".")
		}
		if !expediteCriticalSecurityUpdates.IsNull() && !expediteCriticalSecurityUpdates.IsUnknown() {
			diags.AddAttributeError(at.AtName("expedite_critical_security_updates"), "Unused upgrade setting",
				"deployment_upgrade.expedite_critical_security_updates has no effect while mode = \"pinned\".")
		}
		if pinnedVersions.IsNull() {
			diags.AddAttributeError(at.AtName("pinned_versions"), "Missing pinned versions",
				"deployment_upgrade.pinned_versions is required when mode = \"pinned\".")
		}
	}

	if mode.ValueString() == "noUpdates" {
		if !versionUpdateDelayDays.IsNull() && !versionUpdateDelayDays.IsUnknown() {
			diags.AddAttributeError(at.AtName("version_update_delay_days"), "Unused upgrade setting",
				"deployment_upgrade.version_update_delay_days has no effect while mode = \"noUpdates\".")
		}
		if !majorReleaseDelayDays.IsNull() && !majorReleaseDelayDays.IsUnknown() {
			diags.AddAttributeError(at.AtName("major_release_delay_days"), "Unused upgrade setting",
				"deployment_upgrade.major_release_delay_days has no effect while mode = \"noUpdates\".")
		}
		if !patchDelayDays.IsNull() && !patchDelayDays.IsUnknown() {
			diags.AddAttributeError(at.AtName("patch_delay_days"), "Unused upgrade setting",
				"deployment_upgrade.patch_delay_days has no effect while mode = \"noUpdates\".")
		}
		if !pinnedVersions.IsNull() && !pinnedVersions.IsUnknown() {
			diags.AddAttributeError(at.AtName("pinned_versions"), "Unused upgrade setting",
				"deployment_upgrade.pinned_versions has no effect while mode = \"noUpdates\".")
		}
		if !forceRollback.IsNull() && !forceRollback.IsUnknown() {
			diags.AddAttributeError(at.AtName("force_rollback"), "Unused upgrade setting",
				"deployment_upgrade.force_rollback has no effect while mode = \"noUpdates\".")
		}
		if !expediteCriticalSecurityUpdates.IsNull() && !expediteCriticalSecurityUpdates.IsUnknown() {
			diags.AddAttributeError(at.AtName("expedite_critical_security_updates"), "Unused upgrade setting",
				"deployment_upgrade.expedite_critical_security_updates has no effect while mode = \"noUpdates\".")
		}
		if !gracePeriodHours.IsNull() && !gracePeriodHours.IsUnknown() {
			diags.AddAttributeError(at.AtName("grace_period_hours"), "Unused upgrade setting",
				"deployment_upgrade.grace_period_hours has no effect while mode = \"noUpdates\".")
		}
	}

	// A delay of zero takes updates immediately, so there is nothing left to expedite.
	if !versionUpdateDelayDays.IsNull() && !versionUpdateDelayDays.IsUnknown() && versionUpdateDelayDays.ValueInt64() == 0 &&
		!expediteCriticalSecurityUpdates.IsNull() && !expediteCriticalSecurityUpdates.IsUnknown() {
		diags.AddAttributeError(at.AtName("expedite_critical_security_updates"), "Nothing to expedite",
			"deployment_upgrade.expedite_critical_security_updates has no effect while version_update_delay_days = 0.")
	}
	if !patchDelayDays.IsNull() && !patchDelayDays.IsUnknown() && patchDelayDays.ValueInt64() == 0 &&
		!expediteCriticalSecurityUpdates.IsNull() && !expediteCriticalSecurityUpdates.IsUnknown() {
		diags.AddAttributeError(at.AtName("expedite_critical_security_updates"), "Nothing to expedite",
			"deployment_upgrade.expedite_critical_security_updates has no effect while patch_delay_days = 0.")
	}

	if !patchDelayDays.IsNull() && !patchDelayDays.IsUnknown() && !majorReleaseDelayDays.IsNull() && !majorReleaseDelayDays.IsUnknown() &&
		patchDelayDays.ValueInt64() > majorReleaseDelayDays.ValueInt64() {
		diags.AddAttributeError(at.AtName("patch_delay_days"), "Patch delay exceeds major delay",
			"deployment_upgrade.patch_delay_days ("+strconv.FormatInt(patchDelayDays.ValueInt64(), 10)+") must be less "+
				"than or equal to major_release_delay_days ("+strconv.FormatInt(majorReleaseDelayDays.ValueInt64(), 10)+").")
	}
}

// value is sent as raw JSON, so text that does not parse cannot be sent at all.
func validateEnterpriseBrowserPolicies(ctx context.Context, browserPoliciesObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if browserPoliciesObject.IsNull() || browserPoliciesObject.IsUnknown() {
		return
	}
	browserPolicies, d := gen.NewEnterpriseBrowserPoliciesValue(gen.EnterpriseBrowserPoliciesValue{}.AttributeTypes(ctx), browserPoliciesObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("enterprise_browser_policies")
	mode := browserPolicies.Mode
	policies := browserPolicies.Policies

	if mode.ValueString() == "enabled" && (policies.IsNull() || (!policies.IsUnknown() && len(policies.Elements()) == 0)) {
		diags.AddAttributeError(at.AtName("policies"), "Missing policies",
			"enterprise_browser_policies.policies is required when mode = \"enabled\".")
	}
	if mode.ValueString() == "disabled" && !policies.IsNull() && !policies.IsUnknown() && len(policies.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("policies"), "Unused policies",
			"enterprise_browser_policies.policies has no effect while mode = \"disabled\".")
	}

	if policies.IsNull() || policies.IsUnknown() {
		return
	}
	for i, element := range policies.Elements() {
		policy, ok := element.(gen.PoliciesValue)
		if !ok {
			diags.AddAttributeError(at.AtName("policies").AtListIndex(i), "Unexpected value type",
				fmt.Sprintf("enterprise_browser_policies.policies[%d] is a %T, not a gen.PoliciesValue. This is a bug in the provider.", i, element))
			continue
		}
		if policy.IsNull() || policy.IsUnknown() {
			continue
		}
		value := policy.Value
		if value.IsNull() || value.IsUnknown() || json.Valid([]byte(value.ValueString())) {
			continue
		}
		diags.AddAttributeError(at.AtName("policies").AtListIndex(i).AtName("value"),
			"Invalid policy value",
			"enterprise_browser_policies.policies["+strconv.Itoa(i)+"].value must be JSON. "+
				"Wrap it in jsonencode(), e.g. jsonencode(true) or jsonencode("+strconv.Quote(value.ValueString())+").")
	}
}

func validateExtensionForceInstall(ctx context.Context, forceInstallObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if forceInstallObject.IsNull() || forceInstallObject.IsUnknown() {
		return
	}
	forceInstall, d := gen.NewExtensionForceInstallValue(gen.ExtensionForceInstallValue{}.AttributeTypes(ctx), forceInstallObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("extension_force_install")
	extensions := forceInstall.Extensions

	if extensions.IsNull() || extensions.IsUnknown() {
		return
	}
	firstIndexOfID := map[string]int{}
	for i, element := range extensions.Elements() {
		extensionAt := at.AtName("extensions").AtListIndex(i)
		label := "extension_force_install.extensions[" + strconv.Itoa(i) + "]"
		extension, ok := element.(gen.ExtensionsValue)
		if !ok {
			diags.AddAttributeError(extensionAt, "Unexpected value type",
				fmt.Sprintf("%s is a %T, not a gen.ExtensionsValue. This is a bug in the provider.", label, element))
			continue
		}
		if extension.IsNull() || extension.IsUnknown() {
			continue
		}
		id := extension.Id
		source := extension.Source
		sourceURL := extension.SourceUrl
		customConfiguration := extension.CustomConfiguration

		if !id.IsNull() && !id.IsUnknown() {
			if first, duplicate := firstIndexOfID[id.ValueString()]; duplicate {
				diags.AddAttributeError(extensionAt.AtName("id"), "Duplicate extension",
					label+" repeats id "+strconv.Quote(id.ValueString())+", already listed at index "+strconv.Itoa(first)+".")
			} else {
				firstIndexOfID[id.ValueString()] = i
			}
		}

		// The web store resolves the id itself; a custom source needs the URL.
		if source.ValueString() == "customURL" && sourceURL.IsNull() {
			diags.AddAttributeError(extensionAt.AtName("source_url"), "Missing source URL",
				label+".source_url is required when source = \"customURL\".")
		}
		if source.ValueString() == "chromeWebstore" && !sourceURL.IsNull() && !sourceURL.IsUnknown() {
			diags.AddAttributeError(extensionAt.AtName("source_url"), "Unused source URL",
				label+".source_url applies only when source = \"customURL\".")
		}

		if customConfiguration.IsNull() || customConfiguration.IsUnknown() {
			continue
		}
		// Decoded into any: null unmarshals into a map without error.
		var parsed any
		err := json.Unmarshal([]byte(customConfiguration.ValueString()), &parsed)
		_, isObject := parsed.(map[string]any)
		if err != nil || !isObject {
			diags.AddAttributeError(extensionAt.AtName("custom_configuration"), "Invalid custom configuration",
				label+".custom_configuration must be a JSON object.")
		}
	}
}

func validateHomePage(ctx context.Context, homePageObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if homePageObject.IsNull() || homePageObject.IsUnknown() {
		return
	}
	homePage, d := gen.NewHomePageValue(gen.HomePageValue{}.AttributeTypes(ctx), homePageObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("home_page")
	mode := homePage.Mode
	customURL := homePage.CustomUrl

	if mode.ValueString() == "customUrl" && customURL.IsNull() {
		diags.AddAttributeError(at.AtName("custom_url"), "Missing custom_url",
			"home_page.custom_url is required when mode = \"customUrl\".")
	}
	if mode.ValueString() == "userChoice" && !customURL.IsNull() && !customURL.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_url"), "Unused custom_url",
			"home_page.custom_url has no effect while mode = \"userChoice\".")
	}
	if mode.ValueString() == "default" && !customURL.IsNull() && !customURL.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_url"), "Unused custom_url",
			"home_page.custom_url has no effect while mode = \"default\".")
	}
}

func validateIdentityProviderSyncedShortcuts(ctx context.Context, syncedShortcutsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if syncedShortcutsObject.IsNull() || syncedShortcutsObject.IsUnknown() {
		return
	}
	syncedShortcuts, d := gen.NewIdentityProviderSyncedShortcutsValue(gen.IdentityProviderSyncedShortcutsValue{}.AttributeTypes(ctx), syncedShortcutsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("identity_provider_synced_shortcuts")
	action := syncedShortcuts.Action
	idpProvider := syncedShortcuts.IdpProvider
	idpAppsProviderID := syncedShortcuts.IdpAppsProviderId

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() != "enabled" {
		if !idpProvider.IsNull() && !idpProvider.IsUnknown() {
			diags.AddAttributeError(at.AtName("idp_provider"), "Unused shortcut setting",
				"identity_provider_synced_shortcuts.idp_provider has no effect while action = "+
					strconv.Quote(action.ValueString())+".")
		}
		if !idpAppsProviderID.IsNull() && !idpAppsProviderID.IsUnknown() {
			diags.AddAttributeError(at.AtName("idp_apps_provider_id"), "Unused shortcut setting",
				"identity_provider_synced_shortcuts.idp_apps_provider_id has no effect while action = "+
					strconv.Quote(action.ValueString())+".")
		}
		return
	}

	if idpProvider.IsNull() {
		diags.AddAttributeError(at.AtName("idp_provider"), "Missing identity provider",
			"identity_provider_synced_shortcuts.idp_provider is required when action = \"enabled\".")
		return
	}
	if idpProvider.IsUnknown() {
		return
	}

	// Only Entra ID exposes an app-provider id.
	if idpProvider.ValueString() == "entraID" && idpAppsProviderID.IsNull() {
		diags.AddAttributeError(at.AtName("idp_apps_provider_id"), "Missing app provider id",
			"identity_provider_synced_shortcuts.idp_apps_provider_id is required when "+
				"idp_provider = \"entraID\".")
	}
	if idpProvider.ValueString() != "entraID" && !idpAppsProviderID.IsNull() && !idpAppsProviderID.IsUnknown() {
		diags.AddAttributeError(at.AtName("idp_apps_provider_id"), "Unused app provider id",
			"identity_provider_synced_shortcuts.idp_apps_provider_id applies only when "+
				"idp_provider = \"entraID\"; it is "+strconv.Quote(idpProvider.ValueString())+".")
	}
}

func validateInternalNetworkDetection(ctx context.Context, networkDetectionObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if networkDetectionObject.IsNull() || networkDetectionObject.IsUnknown() {
		return
	}
	networkDetection, d := gen.NewInternalNetworkDetectionValue(gen.InternalNetworkDetectionValue{}.AttributeTypes(ctx), networkDetectionObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("internal_network_detection")
	action := networkDetection.Action
	agentDetection := networkDetection.AgentDetection
	hostDetectionObject := networkDetection.HostDetection

	if action.ValueString() == "disabled" && !hostDetectionObject.IsNull() && !hostDetectionObject.IsUnknown() {
		diags.AddAttributeError(at.AtName("host_detection"), "Unused host_detection",
			"internal_network_detection.host_detection has no effect while action = \"disabled\".")
	}
	if action.ValueString() == "disabled" && !agentDetection.IsNull() && !agentDetection.IsUnknown() {
		diags.AddAttributeError(at.AtName("agent_detection"), "Unused agent_detection",
			"internal_network_detection.agent_detection has no effect while action = \"disabled\".")
	}

	if hostDetectionObject.IsNull() || hostDetectionObject.IsUnknown() {
		return
	}
	hostDetection, d := gen.NewHostDetectionValue(gen.HostDetectionValue{}.AttributeTypes(ctx), hostDetectionObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	// An empty expected_ip_addresses is caught by the schema's own size validator.
	if hostDetection.Fqdn.IsNull() {
		diags.AddAttributeError(at.AtName("host_detection").AtName("fqdn"), "Missing host detection setting",
			"internal_network_detection.host_detection.fqdn is required.")
	}
	if hostDetection.ExpectedIpAddresses.IsNull() {
		diags.AddAttributeError(at.AtName("host_detection").AtName("expected_ip_addresses"), "Missing host detection setting",
			"internal_network_detection.host_detection.expected_ip_addresses is required.")
	}
}

func validateManagedShortcuts(ctx context.Context, managedShortcutsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if managedShortcutsObject.IsNull() || managedShortcutsObject.IsUnknown() {
		return
	}
	managedShortcuts, d := gen.NewManagedShortcutsValue(gen.ManagedShortcutsValue{}.AttributeTypes(ctx), managedShortcutsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("managed_shortcuts")
	mode := managedShortcuts.Mode
	shortcuts := managedShortcuts.Shortcuts

	if mode.ValueString() == "setShortcuts" && (shortcuts.IsNull() || (!shortcuts.IsUnknown() && len(shortcuts.Elements()) == 0)) {
		diags.AddAttributeError(at.AtName("shortcuts"), "Missing shortcuts",
			"managed_shortcuts.shortcuts is required when mode = \"setShortcuts\".")
	}
	if mode.ValueString() == "noShortcuts" && !shortcuts.IsNull() && !shortcuts.IsUnknown() && len(shortcuts.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("shortcuts"), "Unused shortcuts",
			"managed_shortcuts.shortcuts has no effect while mode = \"noShortcuts\".")
	}
}

func validateNewTabPage(ctx context.Context, newTabPageObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if newTabPageObject.IsNull() || newTabPageObject.IsUnknown() {
		return
	}
	newTabPage, d := gen.NewNewTabPageValue(gen.NewTabPageValue{}.AttributeTypes(ctx), newTabPageObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("new_tab_page")
	pageType := newTabPage.PageType
	customURL := newTabPage.CustomUrl

	if pageType.ValueString() == "customUrl" && customURL.IsNull() {
		diags.AddAttributeError(at.AtName("custom_url"), "Missing custom_url",
			"new_tab_page.custom_url is required when page_type = \"customUrl\".")
	}
	if pageType.ValueString() == "default" && !customURL.IsNull() && !customURL.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_url"), "Unused custom_url",
			"new_tab_page.custom_url has no effect while page_type = \"default\".")
	}
}

func validateOnBrowserStartup(ctx context.Context, browserStartupObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if browserStartupObject.IsNull() || browserStartupObject.IsUnknown() {
		return
	}
	browserStartup, d := gen.NewOnBrowserStartupValue(gen.OnBrowserStartupValue{}.AttributeTypes(ctx), browserStartupObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("on_browser_startup")
	action := browserStartup.Action
	urlsToOpen := browserStartup.UrlsToOpen

	if action.IsNull() || action.IsUnknown() || urlsToOpen.IsUnknown() {
		return
	}

	opensUrls := action.ValueString() == "openUrls" || action.ValueString() == "restorePreviousSessionAndOpenUrls"
	if opensUrls && len(urlsToOpen.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("urls_to_open"), "Missing URLs",
			"on_browser_startup sets action = "+strconv.Quote(action.ValueString())+" but lists no urls_to_open.")
	}
	if !opensUrls && len(urlsToOpen.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("urls_to_open"), "Unused URLs",
			"on_browser_startup.urls_to_open applies only when action opens URLs; it is "+
				strconv.Quote(action.ValueString())+".")
	}
}

func validateOnboardingWizard(ctx context.Context, wizardObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if wizardObject.IsNull() || wizardObject.IsUnknown() {
		return
	}
	wizard, d := gen.NewOnboardingWizardValue(gen.OnboardingWizardValue{}.AttributeTypes(ctx), wizardObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("onboarding_wizard")
	enabled := wizard.Enabled
	stepsObject := wizard.Steps

	if enabled.IsNull() || enabled.IsUnknown() {
		return
	}

	if !enabled.ValueBool() {
		if !stepsObject.IsNull() && !stepsObject.IsUnknown() {
			diags.AddAttributeError(at.AtName("steps"), "Unused steps",
				"onboarding_wizard.steps has no effect while enabled = false.")
		}
		return
	}

	if stepsObject.IsUnknown() {
		return
	}
	if stepsObject.IsNull() {
		diags.AddAttributeError(at.AtName("steps"), "Missing steps",
			"onboarding_wizard.steps is required when enabled = true.")
		return
	}
	steps, d := gen.NewStepsValue(gen.StepsValue{}.AttributeTypes(ctx), stepsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	// The API requires all eight steps, each with enabled set. An unknown step leaves its enabled unknown.
	complete := true

	welcomeEnabled := basetypes.NewBoolUnknown()
	if steps.Welcome.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("welcome"), "Missing step",
			"onboarding_wizard.steps.welcome is required when enabled = true; set it with enabled = false to skip it.")
	} else if !steps.Welcome.IsUnknown() {
		welcome, d := gen.NewWelcomeValue(gen.WelcomeValue{}.AttributeTypes(ctx), steps.Welcome.Attributes())
		diags.Append(d...)
		if !d.HasError() {
			welcomeEnabled = welcome.Enabled
			if welcomeEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("welcome").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.welcome.enabled is required.")
			}
			if !welcome.Link_.IsNull() && !welcome.Link_.IsUnknown() {
				link, d := gen.NewLink_Value(gen.Link_Value{}.AttributeTypes(ctx), welcome.Link_.Attributes())
				diags.Append(d...)
				if !d.HasError() {
					if link.Label.IsNull() {
						diags.AddAttributeError(at.AtName("steps").AtName("welcome").AtName("link").AtName("label"),
							"Missing link setting", "onboarding_wizard.steps.welcome.link.label is required.")
					}
					if link.Url.IsNull() {
						diags.AddAttributeError(at.AtName("steps").AtName("welcome").AtName("link").AtName("url"),
							"Missing link setting", "onboarding_wizard.steps.welcome.link.url is required.")
					}
				}
			}
		}
	}

	customizeEnabled := basetypes.NewBoolUnknown()
	if steps.Customize.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("customize"), "Missing step",
			"onboarding_wizard.steps.customize is required when enabled = true; set it with enabled = false to skip it.")
	} else if !steps.Customize.IsUnknown() {
		customize, d := gen.NewCustomizeValue(gen.CustomizeValue{}.AttributeTypes(ctx), steps.Customize.Attributes())
		diags.Append(d...)
		if !d.HasError() {
			customizeEnabled = customize.Enabled
			if customizeEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("customize").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.customize.enabled is required.")
			}
		}
	}

	importEnabled := basetypes.NewBoolUnknown()
	if steps.Import_.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("import"), "Missing step",
			"onboarding_wizard.steps.import is required when enabled = true; set it with enabled = false to skip it.")
	} else if !steps.Import_.IsUnknown() {
		importStep, d := gen.NewImport_Value(gen.Import_Value{}.AttributeTypes(ctx), steps.Import_.Attributes())
		diags.Append(d...)
		if !d.HasError() {
			importEnabled = importStep.Enabled
			if importEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("import").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.import.enabled is required.")
			}
		}
	}

	policyEnabled := basetypes.NewBoolUnknown()
	if steps.Policy.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("policy"), "Missing step",
			"onboarding_wizard.steps.policy is required when enabled = true; set it with enabled = false to skip it.")
	} else if !steps.Policy.IsUnknown() {
		policy, d := gen.NewPolicyValue(gen.PolicyValue{}.AttributeTypes(ctx), steps.Policy.Attributes())
		diags.Append(d...)
		if !d.HasError() {
			policyEnabled = policy.Enabled
			if policyEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("policy").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.policy.enabled is required.")
			}
		}
	}

	extensionEnabled := basetypes.NewBoolUnknown()
	if steps.Extension.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("extension"), "Missing step",
			"onboarding_wizard.steps.extension is required when enabled = true; set it with enabled = false to skip it.")
	} else if !steps.Extension.IsUnknown() {
		extension, d := gen.NewExtensionValue(gen.ExtensionValue{}.AttributeTypes(ctx), steps.Extension.Attributes())
		diags.Append(d...)
		if !d.HasError() {
			extensionEnabled = extension.Enabled
			if extensionEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("extension").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.extension.enabled is required.")
			}
		}
	}

	restrictionEnabled := basetypes.NewBoolUnknown()
	if steps.Restriction.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("restriction"), "Missing step",
			"onboarding_wizard.steps.restriction is required when enabled = true; set it with enabled = false to skip it.")
	} else if !steps.Restriction.IsUnknown() {
		restriction, d := gen.NewRestrictionValue(gen.RestrictionValue{}.AttributeTypes(ctx), steps.Restriction.Attributes())
		diags.Append(d...)
		if !d.HasError() {
			restrictionEnabled = restriction.Enabled
			if restrictionEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("restriction").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.restriction.enabled is required.")
			}
		}
	}

	mobileEnabled := basetypes.NewBoolUnknown()
	if steps.Mobile.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("mobile"), "Missing step",
			"onboarding_wizard.steps.mobile is required when enabled = true; set it with enabled = false to skip it.")
	} else if !steps.Mobile.IsUnknown() {
		mobile, d := gen.NewMobileValue(gen.MobileValue{}.AttributeTypes(ctx), steps.Mobile.Attributes())
		diags.Append(d...)
		if !d.HasError() {
			mobileEnabled = mobile.Enabled
			if mobileEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("mobile").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.mobile.enabled is required.")
			}
		}
	}

	passwordManagerEnabled := basetypes.NewBoolUnknown()
	if steps.PasswordManager.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("password_manager"), "Missing step",
			"onboarding_wizard.steps.password_manager is required when enabled = true; set it with enabled = false to skip it.")
	} else if !steps.PasswordManager.IsUnknown() {
		passwordManager, d := gen.NewPasswordManagerValue(gen.PasswordManagerValue{}.AttributeTypes(ctx), steps.PasswordManager.Attributes())
		diags.Append(d...)
		if !d.HasError() {
			passwordManagerEnabled = passwordManager.Enabled
			if passwordManagerEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("password_manager").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.password_manager.enabled is required.")
			}
		}
	}

	// A missing step already has its own error; "every step off" would only repeat it.
	if !complete {
		return
	}

	allKnown := !welcomeEnabled.IsUnknown() && !customizeEnabled.IsUnknown() && !importEnabled.IsUnknown() &&
		!policyEnabled.IsUnknown() && !extensionEnabled.IsUnknown() && !restrictionEnabled.IsUnknown() &&
		!mobileEnabled.IsUnknown() && !passwordManagerEnabled.IsUnknown()
	anyEnabled := welcomeEnabled.ValueBool() || customizeEnabled.ValueBool() || importEnabled.ValueBool() ||
		policyEnabled.ValueBool() || extensionEnabled.ValueBool() || restrictionEnabled.ValueBool() ||
		mobileEnabled.ValueBool() || passwordManagerEnabled.ValueBool()
	if allKnown && !anyEnabled {
		diags.AddAttributeError(at.AtName("steps"), "No step enabled",
			"onboarding_wizard is enabled but every step under steps is disabled, so it would "+
				"show nothing.")
	}
}

func validateProfileSync(ctx context.Context, profileSyncObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if profileSyncObject.IsNull() || profileSyncObject.IsUnknown() {
		return
	}
	profileSync, d := gen.NewProfileSyncValue(gen.ProfileSyncValue{}.AttributeTypes(ctx), profileSyncObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("profile_sync")
	mode := profileSync.Mode
	syncMode := profileSync.SyncMode
	syncTypes := profileSync.SyncTypes

	if mode.IsNull() || mode.IsUnknown() {
		return
	}

	if mode.ValueString() != "enabled" {
		if !syncMode.IsNull() && !syncMode.IsUnknown() {
			diags.AddAttributeError(at.AtName("sync_mode"), "Unused sync setting",
				"profile_sync.sync_mode has no effect while mode = "+strconv.Quote(mode.ValueString())+".")
		}
		if !syncTypes.IsNull() && !syncTypes.IsUnknown() && len(syncTypes.Elements()) > 0 {
			diags.AddAttributeError(at.AtName("sync_types"), "Unused sync setting",
				"profile_sync.sync_types has no effect while mode = "+strconv.Quote(mode.ValueString())+".")
		}
		return
	}

	if syncMode.IsNull() {
		diags.AddAttributeError(at.AtName("sync_mode"), "Missing sync mode",
			"profile_sync.sync_mode is required when mode = \"enabled\".")
		return
	}
	if syncMode.IsUnknown() {
		return
	}

	// sync_types enumerates what to sync, which only "customizeSync" reads.
	if syncMode.ValueString() == "customizeSync" && (syncTypes.IsNull() || (!syncTypes.IsUnknown() && len(syncTypes.Elements()) == 0)) {
		diags.AddAttributeError(at.AtName("sync_types"), "Missing sync types",
			"profile_sync.sync_types is required when sync_mode = \"customizeSync\".")
	}
	if syncMode.ValueString() != "customizeSync" && !syncTypes.IsNull() && !syncTypes.IsUnknown() && len(syncTypes.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("sync_types"), "Unused sync types",
			"profile_sync.sync_types applies only when sync_mode = \"customizeSync\"; it is "+
				strconv.Quote(syncMode.ValueString())+".")
	}
}

func validateProxyAutoConfigurationPacFile(ctx context.Context, pacFileObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if pacFileObject.IsNull() || pacFileObject.IsUnknown() {
		return
	}
	pacFile, d := gen.NewProxyAutoConfigurationPacFileValue(gen.ProxyAutoConfigurationPacFileValue{}.AttributeTypes(ctx), pacFileObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("proxy_auto_configuration_pac_file")
	mode := pacFile.Mode
	pacFileID := pacFile.PacFileId

	if mode.ValueString() == "setPacFile" && pacFileID.IsNull() {
		diags.AddAttributeError(at.AtName("pac_file_id"), "Missing pac_file_id",
			"proxy_auto_configuration_pac_file.pac_file_id is required when mode = \"setPacFile\".")
	}
}

func validateSearchEngineContentFiltering(ctx context.Context, contentFilteringObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if contentFilteringObject.IsNull() || contentFilteringObject.IsUnknown() {
		return
	}
	contentFiltering, d := gen.NewSearchEngineContentFilteringValue(gen.SearchEngineContentFilteringValue{}.AttributeTypes(ctx), contentFilteringObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("search_engine_content_filtering")
	action := contentFiltering.Action
	engines := contentFiltering.Engines

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if !engines.IsUnknown() && action.ValueString() == "enable" && len(engines.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("engines"), "Missing engines",
			"search_engine_content_filtering is enabled but names no engines.")
	}
	if !engines.IsUnknown() && action.ValueString() != "enable" && len(engines.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("engines"), "Unused engines",
			"search_engine_content_filtering.engines has no effect while action = "+
				strconv.Quote(action.ValueString())+".")
	}

	if engines.IsNull() || engines.IsUnknown() {
		return
	}
	firstIndexOfName := map[string]int{}
	for i, element := range engines.Elements() {
		engine, ok := element.(gen.EnginesValue)
		if !ok {
			diags.AddAttributeError(at.AtName("engines").AtListIndex(i), "Unexpected value type",
				fmt.Sprintf("search_engine_content_filtering.engines[%d] is a %T, not a gen.EnginesValue. This is a bug in the provider.", i, element))
			continue
		}
		if engine.IsNull() || engine.IsUnknown() {
			continue
		}
		name := engine.Name
		if name.IsNull() || name.IsUnknown() {
			continue
		}
		if first, duplicate := firstIndexOfName[name.ValueString()]; duplicate {
			diags.AddAttributeError(at.AtName("engines").AtListIndex(i).AtName("name"),
				"Duplicate engine",
				"search_engine_content_filtering.engines["+strconv.Itoa(i)+"] repeats "+
					strconv.Quote(name.ValueString())+", already listed at index "+strconv.Itoa(first)+".")
			continue
		}
		firstIndexOfName[name.ValueString()] = i
	}
}

func validateThemeColor(ctx context.Context, themeColorObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if themeColorObject.IsNull() || themeColorObject.IsUnknown() {
		return
	}
	themeColor, d := gen.NewThemeColorValue(gen.ThemeColorValue{}.AttributeTypes(ctx), themeColorObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("theme_color")
	mode := themeColor.Mode
	color := themeColor.Color

	if mode.ValueString() == "custom" && color.IsNull() {
		diags.AddAttributeError(at.AtName("color"), "Missing color",
			"theme_color.color is required when mode = \"custom\".")
	}
	if mode.ValueString() == "userChoice" && !color.IsNull() && !color.IsUnknown() {
		diags.AddAttributeError(at.AtName("color"), "Unused color",
			"theme_color.color has no effect while mode = \"userChoice\".")
	}
}

const historyCollectionMaxUsers = 50

// An enabled history_collection may only apply to named users. cloud-apps checks this at the rule level, not in the control.
func validateHistoryCollectionScope(ctx context.Context, controlsObject, scopeObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controlsObject.IsNull() || controlsObject.IsUnknown() || scopeObject.IsUnknown() {
		return
	}
	controls, d := gen.NewControlsValue(gen.ControlsValue{}.AttributeTypes(ctx), controlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if controls.HistoryCollection.IsNull() || controls.HistoryCollection.IsUnknown() {
		return
	}
	historyCollection, d := gen.NewHistoryCollectionValue(gen.HistoryCollectionValue{}.AttributeTypes(ctx), controls.HistoryCollection.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	action := historyCollection.Action
	if action.IsNull() || action.IsUnknown() || action.ValueString() == "disable" {
		return
	}

	at := path.Root("scope")

	// No scope applies the rule everywhere, which is the widest scope there is.
	if scopeObject.IsNull() {
		diags.AddAttributeError(at, "History collection needs a limited scope",
			"controls.history_collection is enabled, which applies only to a scope naming "+
				"specific users. Set scope.users.users.")
		return
	}
	scope, d := gen.NewScopeValue(gen.ScopeValue{}.AttributeTypes(ctx), scopeObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	if scope.Users.IsUnknown() {
		return
	}
	if scope.Users.IsNull() {
		diags.AddAttributeError(at.AtName("users"), "History collection needs named users",
			"controls.history_collection is enabled, which applies only to a scope naming "+
				"specific users. Set scope.users.users.")
		return
	}
	users, d := gen.NewUsersValue(gen.UsersValue{}.AttributeTypes(ctx), scope.Users.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	isAny := users.IsAny
	userIDs := users.Users
	userGroupIDs := users.UserGroups

	if isAny.ValueBool() {
		diags.AddAttributeError(at.AtName("users").AtName("is_any"),
			"History collection needs a limited scope",
			"controls.history_collection is enabled, so scope.users.is_any must be false and "+
				"scope.users.users must name the users it applies to.")
	}
	if !userIDs.IsUnknown() && len(userIDs.Elements()) > historyCollectionMaxUsers {
		diags.AddAttributeError(at.AtName("users").AtName("users"), "Too many users",
			"controls.history_collection applies to at most "+
				strconv.Itoa(historyCollectionMaxUsers)+" users; this scope names "+
				strconv.Itoa(len(userIDs.Elements()))+".")
	}
	if !userGroupIDs.IsUnknown() && len(userGroupIDs.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("users").AtName("user_groups"),
			"History collection takes no user groups",
			"controls.history_collection is enabled, which applies to named users only. "+
				"Remove scope.users.user_groups.")
	}

	if scope.DeviceGroups.IsNull() || scope.DeviceGroups.IsUnknown() {
		return
	}
	deviceGroups, d := gen.NewDeviceGroupsValue(gen.DeviceGroupsValue{}.AttributeTypes(ctx), scope.DeviceGroups.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	deviceGroupIDs := deviceGroups.DeviceGroups
	if !deviceGroupIDs.IsUnknown() && len(deviceGroupIDs.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("device_groups").AtName("device_groups"),
			"History collection takes no device groups",
			"controls.history_collection is enabled, which applies to named users only. "+
				"Remove scope.device_groups.device_groups.")
	}
}
