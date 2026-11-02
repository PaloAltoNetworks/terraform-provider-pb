// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// Runs offline, before Configure, so nothing here may call the API.
// An unknown value is never a violation: it may still resolve to a valid one.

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

func validateControls(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controls.IsNull() || controls.IsUnknown() {
		return
	}

	validateAdminMessages(ctx, controls, diags)
	validateSidebar(ctx, controls, diags)
	validateAutoLaunchExternalApplications(ctx, controls, diags)
	validateAutomaticClientCertificateSelection(ctx, controls, diags)
	validateBackgroundImage(ctx, controls, diags)
	validateBrandColor(ctx, controls, diags)
	validateBrowserIcon(ctx, controls, diags)
	validateCompanyLogo(ctx, controls, diags)
	validateCompanyName(ctx, controls, diags)
	validateCustomBrowserPreferences(ctx, controls, diags)
	validateCustomProfilePreferences(ctx, controls, diags)
	validateCustomNotice(ctx, controls, diags)
	validateCustomTexts(ctx, controls, diags)
	validateDefaultSearchProvider(ctx, controls, diags)
	validateDeploymentUpgrade(ctx, controls, diags)
	validateEnterpriseBrowserPolicies(ctx, controls, diags)
	validateExtensionForceInstall(ctx, controls, diags)
	validateHomePage(ctx, controls, diags)
	validateIdentityProviderSyncedShortcuts(ctx, controls, diags)
	validateInternalNetworkDetection(ctx, controls, diags)
	validateManagedShortcuts(ctx, controls, diags)
	validateNewTabPage(ctx, controls, diags)
	validateOnBrowserStartup(ctx, controls, diags)
	validateOnboardingWizard(ctx, controls, diags)
	validateProfileSync(ctx, controls, diags)
	validateProxyAutoConfigurationPacFile(ctx, controls, diags)
	validateSearchEngineContentFiltering(ctx, controls, diags)
	validateThemeColor(ctx, controls, diags)
}

func validateAdminMessages(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["admin_messages"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("admin_messages")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	messages, _ := control.Attributes()["messages"].(basetypes.ListValue)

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
		messageValue, ok := element.(basetypes.ObjectValuable)
		if !ok || messageValue.IsNull() || messageValue.IsUnknown() {
			continue
		}
		message, d := messageValue.ToObjectValue(ctx)
		if d.HasError() {
			continue
		}
		externalLink, _ := message.Attributes()["external_link"].(basetypes.StringValue)
		externalLinkName, _ := message.Attributes()["external_link_name"].(basetypes.StringValue)

		// external_link names the link and external_link_name labels it; one without the other renders nothing.
		if !externalLink.IsUnknown() && !externalLinkName.IsUnknown() && externalLink.IsNull() != externalLinkName.IsNull() {
			diags.AddAttributeError(at.AtName("messages").AtListIndex(i), "Incomplete external link",
				"admin_messages.messages["+strconv.Itoa(i)+"] sets one of external_link and "+
					"external_link_name. Set both, or neither.")
		}
	}
}

func validateSidebar(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["sidebar"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("sidebar")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	shortcuts, _ := control.Attributes()["shortcuts"].(basetypes.ListValue)

	if action.ValueString() == "disable" && !shortcuts.IsNull() && !shortcuts.IsUnknown() && len(shortcuts.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("shortcuts"), "Unused shortcuts",
			"sidebar.shortcuts has no effect while action = \"disable\".")
	}
}

// The spec requires protocol and allowed_origins on every rule, which the schema cannot under an optional parent.
func validateAutoLaunchExternalApplications(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["auto_launch_external_applications"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("auto_launch_external_applications")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	rules, _ := control.Attributes()["rules"].(basetypes.ListValue)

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
		ruleValue, ok := element.(basetypes.ObjectValuable)
		if !ok || ruleValue.IsNull() || ruleValue.IsUnknown() {
			continue
		}
		rule, d := ruleValue.ToObjectValue(ctx)
		if d.HasError() {
			continue
		}
		ruleAt := at.AtName("rules").AtListIndex(i)
		label := "auto_launch_external_applications.rules[" + strconv.Itoa(i) + "]"
		protocol, _ := rule.Attributes()["protocol"].(basetypes.StringValue)
		allowedOrigins, _ := rule.Attributes()["allowed_origins"].(basetypes.ListValue)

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

func validateAutomaticClientCertificateSelection(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["automatic_client_certificate_selection"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("automatic_client_certificate_selection")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	rules, _ := control.Attributes()["rules"].(basetypes.ListValue)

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
		ruleValue, ok := element.(basetypes.ObjectValuable)
		if !ok || ruleValue.IsNull() || ruleValue.IsUnknown() {
			continue
		}
		rule, d := ruleValue.ToObjectValue(ctx)
		if d.HasError() {
			continue
		}
		label := "automatic_client_certificate_selection.rules[" + strconv.Itoa(i) + "]"
		urlPatterns, _ := rule.Attributes()["url_patterns"].(basetypes.ListValue)
		filterValue, _ := rule.Attributes()["filter"].(basetypes.ObjectValuable)

		// An empty url_patterns is caught by the schema's own size validator.
		if urlPatterns.IsNull() {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i).AtName("url_patterns"),
				"Missing URL patterns", label+".url_patterns is required.")
		}
		if filterValue.IsNull() {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i).AtName("filter"),
				"Missing certificate filter", label+".filter is required.")
			continue
		}
		if filterValue.IsUnknown() {
			continue
		}
		filter, d := filterValue.ToObjectValue(ctx)
		if d.HasError() {
			continue
		}
		issuer := filter.Attributes()["issuer"]
		subject := filter.Attributes()["subject"]
		if issuer.IsNull() && subject.IsNull() {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i).AtName("filter"),
				"Empty certificate filter",
				"automatic_client_certificate_selection.rules["+strconv.Itoa(i)+"].filter matches "+
					"nothing: set at least one of issuer or subject.")
		}
	}
}

func validateBackgroundImage(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["background_image"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("background_image")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	pageMode, _ := control.Attributes()["page_mode"].(basetypes.StringValue)
	backgroundImageID, _ := control.Attributes()["background_image_id"].(basetypes.StringValue)
	backgroundColor, _ := control.Attributes()["background_color"].(basetypes.StringValue)
	filterMode, _ := control.Attributes()["background_image_filter_mode"].(basetypes.StringValue)
	filterColor, _ := control.Attributes()["background_image_filter_color"].(basetypes.StringValue)
	filterOpacity, _ := control.Attributes()["background_image_filter_opacity"].(basetypes.StringValue)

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

func validateBrandColor(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["brand_color"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("brand_color")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	color, _ := control.Attributes()["color"].(basetypes.StringValue)

	if mode.ValueString() == "custom" && color.IsNull() {
		diags.AddAttributeError(at.AtName("color"), "Missing color",
			"brand_color.color is required when mode = \"custom\".")
	}
	if mode.ValueString() == "default" && !color.IsNull() && !color.IsUnknown() {
		diags.AddAttributeError(at.AtName("color"), "Unused color",
			"brand_color.color has no effect while mode = \"default\".")
	}
}

func validateBrowserIcon(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["browser_icon"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("browser_icon")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	browserIconID, _ := control.Attributes()["browser_icon_id"].(basetypes.StringValue)

	if mode.ValueString() == "setBrowserIcon" && browserIconID.IsNull() {
		diags.AddAttributeError(at.AtName("browser_icon_id"), "Missing browser_icon_id",
			"browser_icon.browser_icon_id is required when mode = \"setBrowserIcon\".")
	}
	if mode.ValueString() == "usePrismaBrowserIcon" && !browserIconID.IsNull() && !browserIconID.IsUnknown() {
		diags.AddAttributeError(at.AtName("browser_icon_id"), "Unused browser_icon_id",
			"browser_icon.browser_icon_id has no effect while mode = \"usePrismaBrowserIcon\".")
	}
}

func validateCompanyLogo(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["company_logo"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("company_logo")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	companyLogoID, _ := control.Attributes()["company_logo_id"].(basetypes.StringValue)

	if mode.ValueString() == "setCompanyLogo" && companyLogoID.IsNull() {
		diags.AddAttributeError(at.AtName("company_logo_id"), "Missing company_logo_id",
			"company_logo.company_logo_id is required when mode = \"setCompanyLogo\".")
	}
	if mode.ValueString() == "noCompanyLogo" && !companyLogoID.IsNull() && !companyLogoID.IsUnknown() {
		diags.AddAttributeError(at.AtName("company_logo_id"), "Unused company_logo_id",
			"company_logo.company_logo_id has no effect while mode = \"noCompanyLogo\".")
	}
}

func validateCompanyName(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["company_name"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("company_name")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	name, _ := control.Attributes()["name"].(basetypes.StringValue)

	if mode.ValueString() == "setName" && name.IsNull() {
		diags.AddAttributeError(at.AtName("name"), "Missing name",
			"company_name.name is required when mode = \"setName\".")
	}
	if mode.ValueString() == "noName" && !name.IsNull() && !name.IsUnknown() {
		diags.AddAttributeError(at.AtName("name"), "Unused name",
			"company_name.name has no effect while mode = \"noName\".")
	}
}

func validateCustomBrowserPreferences(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["custom_browser_preferences"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("custom_browser_preferences")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	preferences, _ := control.Attributes()["preferences"].(basetypes.StringValue)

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

func validateCustomProfilePreferences(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["custom_profile_preferences"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("custom_profile_preferences")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	preferences, _ := control.Attributes()["preferences"].(basetypes.StringValue)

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

func validateCustomNotice(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["custom_notice"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("custom_notice")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	frequency, _ := control.Attributes()["frequency"].(basetypes.StringValue)
	title, _ := control.Attributes()["title"].(basetypes.StringValue)
	description, _ := control.Attributes()["description"].(basetypes.StringValue)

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

func validateCustomTexts(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["custom_texts"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("custom_texts")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	overrides, _ := control.Attributes()["overrides"].(basetypes.ListValue)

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
		overrideValue, ok := element.(basetypes.ObjectValuable)
		if !ok || overrideValue.IsNull() || overrideValue.IsUnknown() {
			continue
		}
		override, d := overrideValue.ToObjectValue(ctx)
		if d.HasError() {
			continue
		}
		title, _ := override.Attributes()["title"].(basetypes.StringValue)
		description, _ := override.Attributes()["description"].(basetypes.StringValue)
		link := override.Attributes()["link"]
		trigger, _ := override.Attributes()["trigger"].(basetypes.StringValue)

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

func validateDefaultSearchProvider(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["default_search_provider"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("default_search_provider")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	provider, _ := control.Attributes()["provider"].(basetypes.StringValue)
	providerName, _ := control.Attributes()["provider_name"].(basetypes.StringValue)
	searchURL, _ := control.Attributes()["search_url"].(basetypes.StringValue)
	recommended, _ := control.Attributes()["recommended"].(basetypes.BoolValue)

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
		// false is what the API reports when the setting is not in use.
		if recommended.ValueBool() {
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

func validateDeploymentUpgrade(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["deployment_upgrade"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("deployment_upgrade")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	versionUpdateDelayDays, _ := control.Attributes()["version_update_delay_days"].(basetypes.Int64Value)
	majorReleaseDelayDays, _ := control.Attributes()["major_release_delay_days"].(basetypes.Int64Value)
	patchDelayDays, _ := control.Attributes()["patch_delay_days"].(basetypes.Int64Value)
	gracePeriodHours, _ := control.Attributes()["grace_period_hours"].(basetypes.Int64Value)
	expediteCriticalSecurityUpdates, _ := control.Attributes()["expedite_critical_security_updates"].(basetypes.BoolValue)
	pinnedVersions := control.Attributes()["pinned_versions"]
	forceRollback := control.Attributes()["force_rollback"]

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
		if expediteCriticalSecurityUpdates.ValueBool() {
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
		if expediteCriticalSecurityUpdates.ValueBool() {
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
		expediteCriticalSecurityUpdates.ValueBool() {
		diags.AddAttributeError(at.AtName("expedite_critical_security_updates"), "Nothing to expedite",
			"deployment_upgrade.expedite_critical_security_updates has no effect while version_update_delay_days = 0.")
	}
	if !patchDelayDays.IsNull() && !patchDelayDays.IsUnknown() && patchDelayDays.ValueInt64() == 0 &&
		expediteCriticalSecurityUpdates.ValueBool() {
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
func validateEnterpriseBrowserPolicies(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["enterprise_browser_policies"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("enterprise_browser_policies")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	policies, _ := control.Attributes()["policies"].(basetypes.ListValue)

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
		policyValue, ok := element.(basetypes.ObjectValuable)
		if !ok || policyValue.IsNull() || policyValue.IsUnknown() {
			continue
		}
		policy, d := policyValue.ToObjectValue(ctx)
		if d.HasError() {
			continue
		}
		value, _ := policy.Attributes()["value"].(basetypes.StringValue)
		if value.IsNull() || value.IsUnknown() || json.Valid([]byte(value.ValueString())) {
			continue
		}
		diags.AddAttributeError(at.AtName("policies").AtListIndex(i).AtName("value"),
			"Invalid policy value",
			"enterprise_browser_policies.policies["+strconv.Itoa(i)+"].value must be JSON. "+
				"Wrap it in jsonencode(), e.g. jsonencode(true) or jsonencode("+strconv.Quote(value.ValueString())+").")
	}
}

func validateExtensionForceInstall(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["extension_force_install"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("extension_force_install")
	extensions, _ := control.Attributes()["extensions"].(basetypes.ListValue)

	if extensions.IsNull() || extensions.IsUnknown() {
		return
	}
	firstIndexOfID := map[string]int{}
	for i, element := range extensions.Elements() {
		extensionValue, ok := element.(basetypes.ObjectValuable)
		if !ok || extensionValue.IsNull() || extensionValue.IsUnknown() {
			continue
		}
		extension, d := extensionValue.ToObjectValue(ctx)
		if d.HasError() {
			continue
		}
		extensionAt := at.AtName("extensions").AtListIndex(i)
		label := "extension_force_install.extensions[" + strconv.Itoa(i) + "]"
		id, _ := extension.Attributes()["id"].(basetypes.StringValue)
		source, _ := extension.Attributes()["source"].(basetypes.StringValue)
		sourceURL, _ := extension.Attributes()["source_url"].(basetypes.StringValue)
		customConfiguration, _ := extension.Attributes()["custom_configuration"].(basetypes.StringValue)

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

func validateHomePage(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["home_page"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("home_page")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	customURL, _ := control.Attributes()["custom_url"].(basetypes.StringValue)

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

func validateIdentityProviderSyncedShortcuts(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["identity_provider_synced_shortcuts"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("identity_provider_synced_shortcuts")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	idpProvider, _ := control.Attributes()["idp_provider"].(basetypes.StringValue)
	idpAppsProviderID, _ := control.Attributes()["idp_apps_provider_id"].(basetypes.StringValue)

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

func validateInternalNetworkDetection(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["internal_network_detection"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("internal_network_detection")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	agentDetection, _ := control.Attributes()["agent_detection"].(basetypes.BoolValue)
	hostDetectionValue, _ := control.Attributes()["host_detection"].(basetypes.ObjectValuable)

	if action.ValueString() == "disabled" && !hostDetectionValue.IsNull() && !hostDetectionValue.IsUnknown() {
		diags.AddAttributeError(at.AtName("host_detection"), "Unused host_detection",
			"internal_network_detection.host_detection has no effect while action = \"disabled\".")
	}
	// false is what the API reports, and falsebooleans.go restores, when agent detection is off.
	if action.ValueString() == "disabled" && agentDetection.ValueBool() {
		diags.AddAttributeError(at.AtName("agent_detection"), "Unused agent_detection",
			"internal_network_detection.agent_detection has no effect while action = \"disabled\".")
	}

	if hostDetectionValue.IsNull() || hostDetectionValue.IsUnknown() {
		return
	}
	hostDetection, d := hostDetectionValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	// An empty expected_ip_addresses is caught by the schema's own size validator.
	if hostDetection.Attributes()["fqdn"].IsNull() {
		diags.AddAttributeError(at.AtName("host_detection").AtName("fqdn"), "Missing host detection setting",
			"internal_network_detection.host_detection.fqdn is required.")
	}
	if hostDetection.Attributes()["expected_ip_addresses"].IsNull() {
		diags.AddAttributeError(at.AtName("host_detection").AtName("expected_ip_addresses"), "Missing host detection setting",
			"internal_network_detection.host_detection.expected_ip_addresses is required.")
	}
}

func validateManagedShortcuts(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["managed_shortcuts"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("managed_shortcuts")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	shortcuts, _ := control.Attributes()["shortcuts"].(basetypes.ListValue)

	if mode.ValueString() == "setShortcuts" && (shortcuts.IsNull() || (!shortcuts.IsUnknown() && len(shortcuts.Elements()) == 0)) {
		diags.AddAttributeError(at.AtName("shortcuts"), "Missing shortcuts",
			"managed_shortcuts.shortcuts is required when mode = \"setShortcuts\".")
	}
	if mode.ValueString() == "noShortcuts" && !shortcuts.IsNull() && !shortcuts.IsUnknown() && len(shortcuts.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("shortcuts"), "Unused shortcuts",
			"managed_shortcuts.shortcuts has no effect while mode = \"noShortcuts\".")
	}
}

func validateNewTabPage(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["new_tab_page"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("new_tab_page")
	pageType, _ := control.Attributes()["page_type"].(basetypes.StringValue)
	customURL, _ := control.Attributes()["custom_url"].(basetypes.StringValue)

	if pageType.ValueString() == "customUrl" && customURL.IsNull() {
		diags.AddAttributeError(at.AtName("custom_url"), "Missing custom_url",
			"new_tab_page.custom_url is required when page_type = \"customUrl\".")
	}
	if pageType.ValueString() == "default" && !customURL.IsNull() && !customURL.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_url"), "Unused custom_url",
			"new_tab_page.custom_url has no effect while page_type = \"default\".")
	}
}

func validateOnBrowserStartup(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["on_browser_startup"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("on_browser_startup")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	urlsToOpen, _ := control.Attributes()["urls_to_open"].(basetypes.ListValue)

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

func validateOnboardingWizard(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["onboarding_wizard"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("onboarding_wizard")
	enabled, _ := control.Attributes()["enabled"].(basetypes.BoolValue)
	stepsValue, _ := control.Attributes()["steps"].(basetypes.ObjectValuable)

	if enabled.IsNull() || enabled.IsUnknown() {
		return
	}

	if !enabled.ValueBool() {
		if !stepsValue.IsNull() && !stepsValue.IsUnknown() {
			diags.AddAttributeError(at.AtName("steps"), "Unused steps",
				"onboarding_wizard.steps has no effect while enabled = false.")
		}
		return
	}

	if stepsValue.IsUnknown() {
		return
	}
	if stepsValue.IsNull() {
		diags.AddAttributeError(at.AtName("steps"), "Missing steps",
			"onboarding_wizard.steps is required when enabled = true.")
		return
	}
	steps, d := stepsValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}

	// The API requires all eight steps, each with enabled set. An unknown step leaves its enabled unknown.
	complete := true

	welcomeEnabled := basetypes.NewBoolUnknown()
	welcomeValue, _ := steps.Attributes()["welcome"].(basetypes.ObjectValuable)
	if welcomeValue.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("welcome"), "Missing step",
			"onboarding_wizard.steps.welcome is required when enabled = true; set it with enabled = false to skip it.")
	} else if !welcomeValue.IsUnknown() {
		welcome, d := welcomeValue.ToObjectValue(ctx)
		if !d.HasError() {
			welcomeEnabled, _ = welcome.Attributes()["enabled"].(basetypes.BoolValue)
			if welcomeEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("welcome").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.welcome.enabled is required.")
			}
			linkValue, _ := welcome.Attributes()["link"].(basetypes.ObjectValuable)
			if !linkValue.IsNull() && !linkValue.IsUnknown() {
				link, d := linkValue.ToObjectValue(ctx)
				if !d.HasError() {
					if link.Attributes()["label"].IsNull() {
						diags.AddAttributeError(at.AtName("steps").AtName("welcome").AtName("link").AtName("label"),
							"Missing link setting", "onboarding_wizard.steps.welcome.link.label is required.")
					}
					if link.Attributes()["url"].IsNull() {
						diags.AddAttributeError(at.AtName("steps").AtName("welcome").AtName("link").AtName("url"),
							"Missing link setting", "onboarding_wizard.steps.welcome.link.url is required.")
					}
				}
			}
		}
	}

	customizeEnabled := basetypes.NewBoolUnknown()
	customizeValue, _ := steps.Attributes()["customize"].(basetypes.ObjectValuable)
	if customizeValue.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("customize"), "Missing step",
			"onboarding_wizard.steps.customize is required when enabled = true; set it with enabled = false to skip it.")
	} else if !customizeValue.IsUnknown() {
		customize, d := customizeValue.ToObjectValue(ctx)
		if !d.HasError() {
			customizeEnabled, _ = customize.Attributes()["enabled"].(basetypes.BoolValue)
			if customizeEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("customize").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.customize.enabled is required.")
			}
		}
	}

	importEnabled := basetypes.NewBoolUnknown()
	importValue, _ := steps.Attributes()["import"].(basetypes.ObjectValuable)
	if importValue.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("import"), "Missing step",
			"onboarding_wizard.steps.import is required when enabled = true; set it with enabled = false to skip it.")
	} else if !importValue.IsUnknown() {
		importStep, d := importValue.ToObjectValue(ctx)
		if !d.HasError() {
			importEnabled, _ = importStep.Attributes()["enabled"].(basetypes.BoolValue)
			if importEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("import").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.import.enabled is required.")
			}
		}
	}

	policyEnabled := basetypes.NewBoolUnknown()
	policyValue, _ := steps.Attributes()["policy"].(basetypes.ObjectValuable)
	if policyValue.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("policy"), "Missing step",
			"onboarding_wizard.steps.policy is required when enabled = true; set it with enabled = false to skip it.")
	} else if !policyValue.IsUnknown() {
		policy, d := policyValue.ToObjectValue(ctx)
		if !d.HasError() {
			policyEnabled, _ = policy.Attributes()["enabled"].(basetypes.BoolValue)
			if policyEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("policy").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.policy.enabled is required.")
			}
		}
	}

	extensionEnabled := basetypes.NewBoolUnknown()
	extensionValue, _ := steps.Attributes()["extension"].(basetypes.ObjectValuable)
	if extensionValue.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("extension"), "Missing step",
			"onboarding_wizard.steps.extension is required when enabled = true; set it with enabled = false to skip it.")
	} else if !extensionValue.IsUnknown() {
		extension, d := extensionValue.ToObjectValue(ctx)
		if !d.HasError() {
			extensionEnabled, _ = extension.Attributes()["enabled"].(basetypes.BoolValue)
			if extensionEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("extension").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.extension.enabled is required.")
			}
		}
	}

	restrictionEnabled := basetypes.NewBoolUnknown()
	restrictionValue, _ := steps.Attributes()["restriction"].(basetypes.ObjectValuable)
	if restrictionValue.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("restriction"), "Missing step",
			"onboarding_wizard.steps.restriction is required when enabled = true; set it with enabled = false to skip it.")
	} else if !restrictionValue.IsUnknown() {
		restriction, d := restrictionValue.ToObjectValue(ctx)
		if !d.HasError() {
			restrictionEnabled, _ = restriction.Attributes()["enabled"].(basetypes.BoolValue)
			if restrictionEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("restriction").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.restriction.enabled is required.")
			}
		}
	}

	mobileEnabled := basetypes.NewBoolUnknown()
	mobileValue, _ := steps.Attributes()["mobile"].(basetypes.ObjectValuable)
	if mobileValue.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("mobile"), "Missing step",
			"onboarding_wizard.steps.mobile is required when enabled = true; set it with enabled = false to skip it.")
	} else if !mobileValue.IsUnknown() {
		mobile, d := mobileValue.ToObjectValue(ctx)
		if !d.HasError() {
			mobileEnabled, _ = mobile.Attributes()["enabled"].(basetypes.BoolValue)
			if mobileEnabled.IsNull() {
				complete = false
				diags.AddAttributeError(at.AtName("steps").AtName("mobile").AtName("enabled"), "Missing step setting",
					"onboarding_wizard.steps.mobile.enabled is required.")
			}
		}
	}

	passwordManagerEnabled := basetypes.NewBoolUnknown()
	passwordManagerValue, _ := steps.Attributes()["password_manager"].(basetypes.ObjectValuable)
	if passwordManagerValue.IsNull() {
		complete = false
		diags.AddAttributeError(at.AtName("steps").AtName("password_manager"), "Missing step",
			"onboarding_wizard.steps.password_manager is required when enabled = true; set it with enabled = false to skip it.")
	} else if !passwordManagerValue.IsUnknown() {
		passwordManager, d := passwordManagerValue.ToObjectValue(ctx)
		if !d.HasError() {
			passwordManagerEnabled, _ = passwordManager.Attributes()["enabled"].(basetypes.BoolValue)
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

func validateProfileSync(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["profile_sync"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("profile_sync")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	syncMode, _ := control.Attributes()["sync_mode"].(basetypes.StringValue)
	syncTypes, _ := control.Attributes()["sync_types"].(basetypes.ListValue)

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

func validateProxyAutoConfigurationPacFile(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["proxy_auto_configuration_pac_file"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("proxy_auto_configuration_pac_file")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	pacFileID, _ := control.Attributes()["pac_file_id"].(basetypes.StringValue)

	if mode.ValueString() == "setPacFile" && pacFileID.IsNull() {
		diags.AddAttributeError(at.AtName("pac_file_id"), "Missing pac_file_id",
			"proxy_auto_configuration_pac_file.pac_file_id is required when mode = \"setPacFile\".")
	}
}

func validateSearchEngineContentFiltering(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["search_engine_content_filtering"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("search_engine_content_filtering")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	engines, _ := control.Attributes()["engines"].(basetypes.ListValue)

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
		engineValue, ok := element.(basetypes.ObjectValuable)
		if !ok || engineValue.IsNull() || engineValue.IsUnknown() {
			continue
		}
		engine, d := engineValue.ToObjectValue(ctx)
		if d.HasError() {
			continue
		}
		name, _ := engine.Attributes()["name"].(basetypes.StringValue)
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

func validateThemeColor(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	controlValue, ok := controls.Attributes()["theme_color"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	at := path.Root("controls").AtName("theme_color")
	mode, _ := control.Attributes()["mode"].(basetypes.StringValue)
	color, _ := control.Attributes()["color"].(basetypes.StringValue)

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
func validateHistoryCollectionScope(ctx context.Context, controls, scope basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controls.IsNull() || controls.IsUnknown() || scope.IsUnknown() {
		return
	}
	controlValue, ok := controls.Attributes()["history_collection"].(basetypes.ObjectValuable)
	if !ok || controlValue.IsNull() || controlValue.IsUnknown() {
		return
	}
	control, d := controlValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	if action.IsNull() || action.IsUnknown() || action.ValueString() == "disable" {
		return
	}

	at := path.Root("scope")

	// No scope applies the rule everywhere, which is the widest scope there is.
	if scope.IsNull() {
		diags.AddAttributeError(at, "History collection needs a limited scope",
			"controls.history_collection is enabled, which applies only to a scope naming "+
				"specific users. Set scope.users.users.")
		return
	}

	usersValue, ok := scope.Attributes()["users"].(basetypes.ObjectValuable)
	if ok && usersValue.IsUnknown() {
		return
	}
	if !ok || usersValue.IsNull() {
		diags.AddAttributeError(at.AtName("users"), "History collection needs named users",
			"controls.history_collection is enabled, which applies only to a scope naming "+
				"specific users. Set scope.users.users.")
		return
	}
	users, d := usersValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	isAny, _ := users.Attributes()["is_any"].(basetypes.BoolValue)
	userIDs, _ := users.Attributes()["users"].(basetypes.SetValue)
	userGroupIDs, _ := users.Attributes()["user_groups"].(basetypes.SetValue)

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

	deviceGroupsValue, ok := scope.Attributes()["device_groups"].(basetypes.ObjectValuable)
	if !ok || deviceGroupsValue.IsNull() || deviceGroupsValue.IsUnknown() {
		return
	}
	deviceGroups, d := deviceGroupsValue.ToObjectValue(ctx)
	if d.HasError() {
		return
	}
	deviceGroupIDs, _ := deviceGroups.Attributes()["device_groups"].(basetypes.SetValue)
	if !deviceGroupIDs.IsUnknown() && len(deviceGroupIDs.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("device_groups").AtName("device_groups"),
			"History collection takes no device groups",
			"controls.history_collection is enabled, which applies to named users only. "+
				"Remove scope.device_groups.device_groups.")
	}
}
