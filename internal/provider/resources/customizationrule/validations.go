// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// Runs offline, before Configure, so nothing here may call the API. Anything
// needing server state stays with the server: whether an asset id exists,
// whether a control is licensed for the tenant, whether a section id is
// reserved.
//
// No ConfigValidators: resourcevalidator is presence-only and reports whenever
// every listed path is null, with no concept of an absent parent. All 39
// controls are Optional parents, so none of it is safe here.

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

	validateGated(ctx, controls, diags)
	validateAdminMessages(ctx, controls, diags)
	validateAutoLaunchExternalApplications(ctx, controls, diags)
	validateAutomaticClientCertificateSelection(ctx, controls, diags)
	validateBackgroundImage(ctx, controls, diags)
	validateCustomNotice(ctx, controls, diags)
	validateCustomTexts(ctx, controls, diags)
	validateDefaultSearchProvider(ctx, controls, diags)
	validateDeploymentUpgrade(ctx, controls, diags)
	validateEnterpriseBrowserPolicies(ctx, controls, diags)
	validateExtensionForceInstall(ctx, controls, diags)
	validateIdentityProviderSyncedShortcuts(ctx, controls, diags)
	validateInternalNetworkDetection(ctx, controls, diags)
	validateJSONPreferences(ctx, controls, diags)
	validateOnBrowserStartup(ctx, controls, diags)
	validateOnboardingWizard(ctx, controls, diags)
	validateProfileSync(ctx, controls, diags)
	validateRequestDesktopMobileSite(ctx, controls, diags)
	validateSearchEngineContentFiltering(ctx, controls, diags)
}

// Every name in gatedAttributes is matched against the config by string, so a
// typo reads as "not configured" and lets a bad configuration through in
// silence. Fail at startup instead.
func init() {
	ctx := context.Background()
	controls := gen.ControlsValue{}.AttributeTypes(ctx)

	for _, rule := range gatedAttributes {
		typ, ok := controls[rule.control]
		if !ok {
			panic("customizationrule: " + rule.control + " is not a control")
		}
		object, ok := typ.(basetypes.ObjectTypable)
		if !ok {
			panic("customizationrule: " + rule.control + " is not an object")
		}
		withAttrs, ok := object.ValueType(ctx).(interface {
			AttributeTypes(context.Context) map[string]attr.Type
		})
		if !ok {
			panic("customizationrule: " + rule.control + " has no attribute types")
		}
		attrs := withAttrs.AttributeTypes(ctx)
		for _, name := range []string{rule.discriminator, rule.attribute} {
			if _, ok := attrs[name]; !ok {
				panic("customizationrule: " + name + " is not an attribute of " + rule.control)
			}
		}
	}
}

// --- the repeating shape --------------------------------------------------

// Most controls gate one attribute on their discriminator: required under one
// value, forbidden under the others. Nineteen rules of that shape, written as
// data rather than nineteen near-identical functions.
//
// requiredWhen and forbiddenWhen are both explicit. Listing only one and
// inferring the other would be wrong wherever a third enum value leaves the
// attribute merely optional — default_search_provider.action has three.
type gatedAttribute struct {
	control, discriminator, attribute string
	requiredWhen                      []string
	forbiddenWhen                     []string
}

var gatedAttributes = []gatedAttribute{
	{"admin_messages", "mode", "messages", []string{"enabled"}, []string{"disabled"}},
	{"sidebar", "action", "shortcuts", nil, []string{"disable"}},
	{"auto_launch_external_applications", "action", "rules", []string{"bypassPrompt"}, []string{"alwaysPromptUser"}},
	{"automatic_client_certificate_selection", "action", "rules", []string{"enable"}, []string{"disable"}},
	{"brand_color", "mode", "color", []string{"custom"}, []string{"default"}},
	{"browser_icon", "mode", "browser_icon_id", []string{"setBrowserIcon"}, []string{"usePrismaBrowserIcon"}},
	{"company_logo", "mode", "company_logo_id", []string{"setCompanyLogo"}, []string{"noCompanyLogo"}},
	{"company_name", "mode", "name", []string{"setName"}, []string{"noName"}},
	{"custom_browser_preferences", "mode", "preferences", []string{"enabled"}, []string{"disabled"}},
	{"custom_profile_preferences", "mode", "preferences", []string{"enabled"}, []string{"disabled"}},
	{"custom_texts", "mode", "overrides", []string{"customizeTexts"}, []string{"useDefaultTexts"}},
	{"enterprise_browser_policies", "mode", "policies", []string{"enabled"}, []string{"disabled"}},
	{"home_page", "mode", "custom_url", []string{"customUrl"}, []string{"userChoice", "default"}},
	{"internal_network_detection", "action", "host_detection", nil, []string{"disabled"}},
	{"internal_network_detection", "action", "agent_detection", nil, []string{"disabled"}},
	{"managed_shortcuts", "mode", "shortcuts", []string{"setShortcuts"}, []string{"noShortcuts"}},
	{"new_tab_page", "page_type", "custom_url", []string{"customUrl"}, []string{"default"}},
	{"proxy_auto_configuration_pac_file", "mode", "pac_file_id", []string{"setPacFile"}, nil},
	{"theme_color", "mode", "color", []string{"custom"}, []string{"userChoice"}},
}

func validateGated(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	for _, rule := range gatedAttributes {
		c, at, ok := controlAttrs(ctx, controls, rule.control)
		if !ok {
			continue
		}
		value, known := knownString(c[rule.discriminator])
		if !known {
			continue
		}

		switch {
		case contains(rule.requiredWhen, value) && isEmpty(c[rule.attribute]):
			diags.AddAttributeError(at.AtName(rule.attribute), "Missing "+rule.attribute,
				rule.control+"."+rule.attribute+" is required when "+rule.discriminator+" = "+
					strconv.Quote(value)+".")
		case contains(rule.forbiddenWhen, value) && isPresent(c[rule.attribute]):
			diags.AddAttributeError(at.AtName(rule.attribute), "Unused "+rule.attribute,
				rule.control+"."+rule.attribute+" has no effect while "+rule.discriminator+" = "+
					strconv.Quote(value)+".")
		}
	}
}

// --- controls with their own shape ----------------------------------------

func validateAdminMessages(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "admin_messages")
	if !ok {
		return
	}

	// externalLink names the link and externalLinkName labels it; one without
	// the other renders nothing.
	forEachElement(ctx, c["messages"], func(i int, m map[string]attr.Value) {
		link, name := m["external_link"], m["external_link_name"]
		if isPresent(link) != isPresent(name) && !isUnknown(link) && !isUnknown(name) {
			diags.AddAttributeError(at.AtName("messages").AtListIndex(i), "Incomplete external link",
				"admin_messages.messages["+strconv.Itoa(i)+"] sets one of external_link and "+
					"external_link_name. Set both, or neither.")
		}
	})
}

// The spec requires both fields on every rule. The schema cannot, because they
// sit under an optional parent, so an omitted one is a 400 at apply.
func validateAutoLaunchExternalApplications(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "auto_launch_external_applications")
	if !ok {
		return
	}
	forEachElement(ctx, c["rules"], func(i int, rule map[string]attr.Value) {
		ruleAt := at.AtName("rules").AtListIndex(i)
		label := "auto_launch_external_applications.rules[" + strconv.Itoa(i) + "]"
		if isNullFor(rule["protocol"]) {
			diags.AddAttributeError(ruleAt.AtName("protocol"), "Missing protocol",
				label+".protocol is required.")
		}
		if isNullFor(rule["allowed_origins"]) {
			diags.AddAttributeError(ruleAt.AtName("allowed_origins"), "Missing allowed origins",
				label+".allowed_origins is required.")
		} else if n, known := listLength(rule["allowed_origins"]); known && n == 0 {
			diags.AddAttributeError(ruleAt.AtName("allowed_origins"), "Missing allowed origins",
				label+".allowed_origins must list at least one origin.")
		}
	})
}

func validateAutomaticClientCertificateSelection(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "automatic_client_certificate_selection")
	if !ok {
		return
	}

	forEachElement(ctx, c["rules"], func(i int, rule map[string]attr.Value) {
		// Both required by the spec; an empty url_patterns is caught by the
		// schema's own size validator.
		label := "automatic_client_certificate_selection.rules[" + strconv.Itoa(i) + "]"
		if isNullFor(rule["url_patterns"]) {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i).AtName("url_patterns"),
				"Missing URL patterns", label+".url_patterns is required.")
		}
		if isNullFor(rule["filter"]) {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i).AtName("filter"),
				"Missing certificate filter", label+".filter is required.")
			return
		}

		filter, ok := nestedAttrs(ctx, rule["filter"])
		if !ok {
			return
		}
		for _, side := range []string{"issuer", "subject"} {
			if fields, ok := nestedAttrs(ctx, filter[side]); ok && allNull(fields) {
				storedAsUnset(at.AtName("rules").AtListIndex(i).AtName("filter").AtName(side),
					label+".filter."+side+" with no fields set", label+".filter."+side, diags)
			}
		}
		if isEmpty(filter["issuer"]) && isEmpty(filter["subject"]) {
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i).AtName("filter"),
				"Empty certificate filter",
				"automatic_client_certificate_selection.rules["+strconv.Itoa(i)+"].filter matches "+
					"nothing: set at least one of issuer or subject.")
		}
	})
}

func validateBackgroundImage(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "background_image")
	if !ok {
		return
	}

	// Each mode owns a different subset; everything outside it is discarded.
	byMode := map[string][]string{
		"defaultBackground": {"page_mode", "background_image_id", "background_color",
			"background_image_filter_mode", "background_image_filter_color",
			"background_image_filter_opacity"},
		"setImage": {"background_color"},
		"setFillColor": {"background_image_id", "background_image_filter_mode",
			"background_image_filter_color", "background_image_filter_opacity"},
	}
	required := map[string]string{"setImage": "background_image_id", "setFillColor": "background_color"}

	mode, modeKnown := knownString(c["mode"])
	if modeKnown {
		for _, name := range byMode[mode] {
			if isPresent(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused background setting",
					"background_image."+name+" has no effect while mode = "+strconv.Quote(mode)+".")
			}
		}
		if name, ok := required[mode]; ok && isEmpty(c[name]) {
			diags.AddAttributeError(at.AtName(name), "Missing background setting",
				"background_image."+name+" is required when mode = "+strconv.Quote(mode)+".")
		}
	}

	// The filter exists only for an image, and every filter field was already
	// reported as unused above for the other modes.
	if modeKnown && mode != "setImage" {
		return
	}

	// The filter is a second discriminator inside the same control: its colour
	// and opacity belong to "custom" and to nothing else, including unset.
	filterMode, known := knownString(c["background_image_filter_mode"])
	colour, opacity := c["background_image_filter_color"], c["background_image_filter_opacity"]
	switch {
	case known && filterMode == "custom":
		for _, name := range []string{"background_image_filter_color", "background_image_filter_opacity"} {
			if isEmpty(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Missing filter setting",
					"background_image."+name+" is required when background_image_filter_mode = \"custom\".")
			}
		}
	case known && filterMode == "default", isNullFor(c["background_image_filter_mode"]):
		for name, v := range map[string]attr.Value{
			"background_image_filter_color":   colour,
			"background_image_filter_opacity": opacity,
		} {
			if isPresent(v) {
				diags.AddAttributeError(at.AtName(name), "Unused filter setting",
					"background_image."+name+" applies only when background_image_filter_mode = "+
						"\"custom\".")
			}
		}
	}
}

func validateCustomNotice(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "custom_notice")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	fields := []string{"frequency", "title", "description"}
	if action == "showNotice" {
		for _, name := range fields {
			if isEmpty(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Missing notice setting",
					"custom_notice."+name+" is required when action = \"showNotice\".")
			}
		}
		return
	}
	for _, name := range fields {
		if isPresent(c[name]) {
			diags.AddAttributeError(at.AtName(name), "Unused notice setting",
				"custom_notice."+name+" has no effect while action = "+strconv.Quote(action)+".")
		}
	}
}

func validateCustomTexts(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "custom_texts")
	if !ok {
		return
	}

	seen := map[string]int{}
	forEachElement(ctx, c["overrides"], func(i int, o map[string]attr.Value) {
		if isEmpty(o["title"]) && isEmpty(o["description"]) && isEmpty(o["link"]) {
			diags.AddAttributeError(at.AtName("overrides").AtListIndex(i), "Empty override",
				"custom_texts.overrides["+strconv.Itoa(i)+"] changes nothing: set at least one of "+
					"title, description or link.")
		}
		trigger, known := knownString(o["trigger"])
		if !known {
			return
		}
		if first, dup := seen[trigger]; dup {
			diags.AddAttributeError(at.AtName("overrides").AtListIndex(i).AtName("trigger"),
				"Duplicate trigger",
				"custom_texts.overrides["+strconv.Itoa(i)+"] repeats trigger "+strconv.Quote(trigger)+
					", already set at index "+strconv.Itoa(first)+".")
			return
		}
		seen[trigger] = i
	})
}

func validateDefaultSearchProvider(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "default_search_provider")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	settings := []string{"provider", "provider_name", "search_url", "recommended"}
	if action != "enable" {
		for _, name := range settings {
			if isPresent(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused search setting",
					"default_search_provider."+name+" has no effect while action = "+
						strconv.Quote(action)+".")
			}
		}
		return
	}

	if isEmpty(c["provider"]) {
		diags.AddAttributeError(at.AtName("provider"), "Missing provider",
			"default_search_provider.provider is required when action = \"enable\".")
		return
	}

	// provider_name and search_url describe a custom engine; a built-in one
	// already has both.
	provider, known := knownString(c["provider"])
	if !known {
		return
	}
	for _, name := range []string{"provider_name", "search_url"} {
		switch {
		case provider == "Custom" && isEmpty(c[name]):
			diags.AddAttributeError(at.AtName(name), "Missing custom provider setting",
				"default_search_provider."+name+" is required when provider = \"Custom\".")
		case provider != "Custom" && isPresent(c[name]):
			diags.AddAttributeError(at.AtName(name), "Unused custom provider setting",
				"default_search_provider."+name+" applies only when provider = \"Custom\"; it is "+
					strconv.Quote(provider)+".")
		}
	}
}

func validateDeploymentUpgrade(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "deployment_upgrade")
	if !ok {
		return
	}

	// Each mode owns a different subset of the schedule.
	forbidden := map[string][]string{
		"default": {"major_release_delay_days", "patch_delay_days", "pinned_versions", "force_rollback"},
		"lts":     {"version_update_delay_days", "pinned_versions", "force_rollback"},
		"pinned": {"version_update_delay_days", "major_release_delay_days", "patch_delay_days",
			"expedite_critical_security_updates"},
		"noUpdates": {"version_update_delay_days", "major_release_delay_days", "patch_delay_days",
			"pinned_versions", "force_rollback", "expedite_critical_security_updates",
			"grace_period_hours"},
	}

	if mode, known := knownString(c["mode"]); known {
		for _, name := range forbidden[mode] {
			if isPresent(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused upgrade setting",
					"deployment_upgrade."+name+" has no effect while mode = "+strconv.Quote(mode)+".")
			}
		}
		if mode == "pinned" && isEmpty(c["pinned_versions"]) {
			diags.AddAttributeError(at.AtName("pinned_versions"), "Missing pinned versions",
				"deployment_upgrade.pinned_versions is required when mode = \"pinned\".")
		}
	}

	for _, name := range []string{"version_update_delay_days", "major_release_delay_days", "patch_delay_days"} {
		if n, known := knownInt(c[name]); known && n == 0 {
			storedAsUnset(at.AtName(name), "deployment_upgrade."+name+" = 0", "deployment_upgrade."+name, diags)
		}
	}

	// An omitted delay is zero, "take it immediately", so there is nothing
	// left to expedite. Each mode reads its own delay.
	delayByMode := map[string]string{"default": "version_update_delay_days", "lts": "patch_delay_days"}
	if mode, known := knownString(c["mode"]); known && delayByMode[mode] != "" {
		name := delayByMode[mode]
		if isNullFor(c[name]) && isPresent(c["expedite_critical_security_updates"]) {
			diags.AddAttributeError(at.AtName("expedite_critical_security_updates"),
				"Nothing to expedite",
				"deployment_upgrade.expedite_critical_security_updates has no effect while "+
					name+" is omitted, which means 0.")
		}
	}

	// The schema enforces each value's enum; only their relation is left.
	patch, patchKnown := knownInt(c["patch_delay_days"])
	major, majorKnown := knownInt(c["major_release_delay_days"])
	if patchKnown && majorKnown && patch > major {
		diags.AddAttributeError(at.AtName("patch_delay_days"), "Patch delay exceeds major delay",
			"deployment_upgrade.patch_delay_days ("+strconv.FormatInt(patch, 10)+") must be less "+
				"than or equal to major_release_delay_days ("+strconv.FormatInt(major, 10)+").")
	}
}

// value is sent as raw JSON, so text that does not parse cannot be sent at all.
func validateEnterpriseBrowserPolicies(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "enterprise_browser_policies")
	if !ok {
		return
	}
	forEachElement(ctx, c["policies"], func(i int, p map[string]attr.Value) {
		v, known := knownString(p["value"])
		if !known || json.Valid([]byte(v)) {
			return
		}
		diags.AddAttributeError(at.AtName("policies").AtListIndex(i).AtName("value"),
			"Invalid policy value",
			"enterprise_browser_policies.policies["+strconv.Itoa(i)+"].value must be JSON. "+
				"Wrap it in jsonencode(), e.g. jsonencode(true) or jsonencode("+strconv.Quote(v)+").")
	})
}

func validateExtensionForceInstall(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "extension_force_install")
	if !ok {
		return
	}

	seen := map[string]int{}
	forEachElement(ctx, c["extensions"], func(i int, e map[string]attr.Value) {
		if id, known := knownString(e["id"]); known {
			if first, dup := seen[id]; dup {
				diags.AddAttributeError(at.AtName("extensions").AtListIndex(i).AtName("id"),
					"Duplicate extension",
					"extension_force_install.extensions["+strconv.Itoa(i)+"] repeats id "+
						strconv.Quote(id)+", already listed at index "+strconv.Itoa(first)+".")
			} else {
				seen[id] = i
			}
		}

		// The web store resolves the id itself; a custom source needs the URL.
		source, known := knownString(e["source"])
		if known {
			switch {
			case source == "customURL" && isEmpty(e["source_url"]):
				diags.AddAttributeError(at.AtName("extensions").AtListIndex(i).AtName("source_url"),
					"Missing source URL",
					"extension_force_install.extensions["+strconv.Itoa(i)+"].source_url is required "+
						"when source = \"customURL\".")
			case source == "chromeWebstore" && isPresent(e["source_url"]):
				diags.AddAttributeError(at.AtName("extensions").AtListIndex(i).AtName("source_url"),
					"Unused source URL",
					"extension_force_install.extensions["+strconv.Itoa(i)+"].source_url applies only "+
						"when source = \"customURL\".")
			}
		}

		if cfg, known := knownString(e["custom_configuration"]); known {
			if !isJSONObject(cfg) {
				diags.AddAttributeError(
					at.AtName("extensions").AtListIndex(i).AtName("custom_configuration"),
					"Invalid custom configuration",
					"extension_force_install.extensions["+strconv.Itoa(i)+"].custom_configuration "+
						"must be a JSON object.")
			}
		}
	})
}

func validateIdentityProviderSyncedShortcuts(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "identity_provider_synced_shortcuts")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	if action != "enabled" {
		for _, name := range []string{"idp_provider", "idp_apps_provider_id"} {
			if isPresent(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused shortcut setting",
					"identity_provider_synced_shortcuts."+name+" has no effect while action = "+
						strconv.Quote(action)+".")
			}
		}
		return
	}

	if isEmpty(c["idp_provider"]) {
		diags.AddAttributeError(at.AtName("idp_provider"), "Missing identity provider",
			"identity_provider_synced_shortcuts.idp_provider is required when action = \"enabled\".")
		return
	}

	// Only Entra ID exposes an app-provider id.
	provider, known := knownString(c["idp_provider"])
	if !known {
		return
	}
	switch {
	case provider == "entraID" && isEmpty(c["idp_apps_provider_id"]):
		diags.AddAttributeError(at.AtName("idp_apps_provider_id"), "Missing app provider id",
			"identity_provider_synced_shortcuts.idp_apps_provider_id is required when "+
				"idp_provider = \"entraID\".")
	case provider != "entraID" && isPresent(c["idp_apps_provider_id"]):
		diags.AddAttributeError(at.AtName("idp_apps_provider_id"), "Unused app provider id",
			"identity_provider_synced_shortcuts.idp_apps_provider_id applies only when "+
				"idp_provider = \"entraID\"; it is "+strconv.Quote(provider)+".")
	}
}

// Both preference controls take a JSON object as a string.
// host_detection needs both fields; an empty expected_ip_addresses is caught by
// the schema's own size validator.
func validateInternalNetworkDetection(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "internal_network_detection")
	if !ok {
		return
	}
	host, ok := nestedAttrs(ctx, c["host_detection"])
	if !ok {
		return
	}
	for _, name := range []string{"fqdn", "expected_ip_addresses"} {
		if isNullFor(host[name]) {
			diags.AddAttributeError(at.AtName("host_detection").AtName(name), "Missing host detection setting",
				"internal_network_detection.host_detection."+name+" is required.")
		}
	}
}

func validateJSONPreferences(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	for _, name := range []string{"custom_browser_preferences", "custom_profile_preferences"} {
		c, at, ok := controlAttrs(ctx, controls, name)
		if !ok {
			continue
		}
		prefs, known := knownString(c["preferences"])
		if !known || prefs == "" {
			continue
		}
		if !isJSONObject(prefs) {
			diags.AddAttributeError(at.AtName("preferences"), "Invalid preferences",
				name+".preferences must be a JSON object.")
		}
	}
}

func validateOnBrowserStartup(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "on_browser_startup")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	opensUrls := action == "openUrls" || action == "restorePreviousSessionAndOpenUrls"
	n, listKnown := listLength(c["urls_to_open"])
	if !listKnown {
		return
	}
	switch {
	case opensUrls && n == 0:
		diags.AddAttributeError(at.AtName("urls_to_open"), "Missing URLs",
			"on_browser_startup sets action = "+strconv.Quote(action)+" but lists no urls_to_open.")
	case !opensUrls && n > 0:
		diags.AddAttributeError(at.AtName("urls_to_open"), "Unused URLs",
			"on_browser_startup.urls_to_open applies only when action opens URLs; it is "+
				strconv.Quote(action)+".")
	}
}

var wizardSteps = []string{"welcome", "customize", "import", "policy", "extension",
	"restriction", "mobile", "password_manager"}

func validateOnboardingWizard(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "onboarding_wizard")
	if !ok {
		return
	}
	enabled, known := knownBool(c["enabled"])
	if !known {
		return
	}

	if !enabled {
		if isPresent(c["steps"]) {
			diags.AddAttributeError(at.AtName("steps"), "Unused steps",
				"onboarding_wizard.steps has no effect while enabled = false.")
		}
		return
	}

	if isUnknown(c["steps"]) {
		return
	}
	steps, ok := nestedAttrs(ctx, c["steps"])
	if !ok {
		diags.AddAttributeError(at.AtName("steps"), "Missing steps",
			"onboarding_wizard.steps is required when enabled = true.")
		return
	}

	// The API requires all eight steps, each with enabled set.
	complete := true
	for _, name := range wizardSteps {
		step := steps[name]
		if isNullFor(step) {
			complete = false
			diags.AddAttributeError(at.AtName("steps").AtName(name), "Missing step",
				"onboarding_wizard.steps."+name+" is required when enabled = true; set it with "+
					"enabled = false to skip it.")
			continue
		}
		s, ok := nestedAttrs(ctx, step)
		if !ok {
			continue
		}
		if isNullFor(s["enabled"]) {
			complete = false
			diags.AddAttributeError(at.AtName("steps").AtName(name).AtName("enabled"), "Missing step setting",
				"onboarding_wizard.steps."+name+".enabled is required.")
		}
		if link, ok := nestedAttrs(ctx, s["link"]); ok {
			for _, field := range []string{"label", "url"} {
				if isNullFor(link[field]) {
					diags.AddAttributeError(at.AtName("steps").AtName(name).AtName("link").AtName(field),
						"Missing link setting",
						"onboarding_wizard.steps."+name+".link."+field+" is required.")
				}
			}
		}
	}
	// A missing step already has its own error; "every step off" would only
	// repeat it.
	if !complete {
		return
	}

	// A wizard with every step switched off shows nothing.
	anyEnabled, allKnown := false, true
	for _, step := range steps {
		if step.IsUnknown() {
			allKnown = false
			continue
		}
		s, ok := nestedAttrs(ctx, step)
		if !ok {
			continue
		}
		on, known := knownBool(s["enabled"])
		if !known {
			allKnown = false
			continue
		}
		if on {
			anyEnabled = true
		}
	}
	if allKnown && !anyEnabled {
		diags.AddAttributeError(at.AtName("steps"), "No step enabled",
			"onboarding_wizard is enabled but every step under steps is disabled, so it would "+
				"show nothing.")
	}
}

func validateProfileSync(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "profile_sync")
	if !ok {
		return
	}
	mode, known := knownString(c["mode"])
	if !known {
		return
	}

	if mode != "enabled" {
		for _, name := range []string{"sync_mode", "sync_types"} {
			if isPresent(c[name]) {
				diags.AddAttributeError(at.AtName(name), "Unused sync setting",
					"profile_sync."+name+" has no effect while mode = "+strconv.Quote(mode)+".")
			}
		}
		return
	}

	if isEmpty(c["sync_mode"]) {
		diags.AddAttributeError(at.AtName("sync_mode"), "Missing sync mode",
			"profile_sync.sync_mode is required when mode = \"enabled\".")
		return
	}

	// sync_types enumerates what to sync, which only "customizeSync" reads.
	syncMode, known := knownString(c["sync_mode"])
	if !known {
		return
	}
	switch {
	case syncMode == "customizeSync" && isEmpty(c["sync_types"]):
		diags.AddAttributeError(at.AtName("sync_types"), "Missing sync types",
			"profile_sync.sync_types is required when sync_mode = \"customizeSync\".")
	case syncMode != "customizeSync" && isPresent(c["sync_types"]):
		diags.AddAttributeError(at.AtName("sync_types"), "Unused sync types",
			"profile_sync.sync_types applies only when sync_mode = \"customizeSync\"; it is "+
				strconv.Quote(syncMode)+".")
	}
}

func validateSearchEngineContentFiltering(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "search_engine_content_filtering")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known {
		return
	}

	n, listKnown := listLength(c["engines"])
	if listKnown {
		switch {
		case action == "enable" && n == 0:
			diags.AddAttributeError(at.AtName("engines"), "Missing engines",
				"search_engine_content_filtering is enabled but names no engines.")
		case action != "enable" && n > 0:
			diags.AddAttributeError(at.AtName("engines"), "Unused engines",
				"search_engine_content_filtering.engines has no effect while action = "+
					strconv.Quote(action)+".")
		}
	}

	seen := map[string]int{}
	forEachElement(ctx, c["engines"], func(i int, e map[string]attr.Value) {
		name, known := knownString(e["name"])
		if !known {
			return
		}
		if first, dup := seen[name]; dup {
			diags.AddAttributeError(at.AtName("engines").AtListIndex(i).AtName("name"),
				"Duplicate engine",
				"search_engine_content_filtering.engines["+strconv.Itoa(i)+"] repeats "+
					strconv.Quote(name)+", already listed at index "+strconv.Itoa(first)+".")
			return
		}
		seen[name] = i
	})
}

// history_collection is the one control whose rules reach outside itself: an
// enabled one may only apply to named users. Checked at the rule level in
// cloud-apps (persistence/validations.go), not in the control, which is why it
// is not in the gatedAttributes table.
//
// The licence check that sits alongside these needs server state, so it stays
// with the server.
func validateHistoryCollectionScope(ctx context.Context, controls, scope basetypes.ObjectValue, diags *diag.Diagnostics) {
	if controls.IsNull() || controls.IsUnknown() || scope.IsUnknown() {
		return
	}
	c, _, ok := controlAttrs(ctx, controls, "history_collection")
	if !ok {
		return
	}
	action, known := knownString(c["action"])
	if !known || action == "disable" {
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

	if isUnknown(scope.Attributes()["users"]) {
		return
	}
	users, ok := nestedAttrs(ctx, scope.Attributes()["users"])
	if !ok {
		diags.AddAttributeError(at.AtName("users"), "History collection needs named users",
			"controls.history_collection is enabled, which applies only to a scope naming "+
				"specific users. Set scope.users.users.")
		return
	}

	if anyUser, known := knownBool(users["is_any"]); known && anyUser {
		diags.AddAttributeError(at.AtName("users").AtName("is_any"),
			"History collection needs a limited scope",
			"controls.history_collection is enabled, so scope.users.is_any must be false and "+
				"scope.users.users must name the users it applies to.")
	}
	if n, known := listLength(users["users"]); known && n > historyCollectionMaxUsers {
		diags.AddAttributeError(at.AtName("users").AtName("users"), "Too many users",
			"controls.history_collection applies to at most "+
				strconv.Itoa(historyCollectionMaxUsers)+" users; this scope names "+
				strconv.Itoa(n)+".")
	}
	if n, known := listLength(users["user_groups"]); known && n > 0 {
		diags.AddAttributeError(at.AtName("users").AtName("user_groups"),
			"History collection takes no user groups",
			"controls.history_collection is enabled, which applies to named users only. "+
				"Remove scope.users.user_groups.")
	}

	if groups, ok := nestedAttrs(ctx, scope.Attributes()["device_groups"]); ok {
		if n, known := listLength(groups["device_groups"]); known && n > 0 {
			diags.AddAttributeError(at.AtName("device_groups").AtName("device_groups"),
				"History collection takes no device groups",
				"controls.history_collection is enabled, which applies to named users only. "+
					"Remove scope.device_groups.device_groups.")
		}
	}
}

const historyCollectionMaxUsers = 50

// --- helpers ---------------------------------------------------------------
//
// Unknown is never a violation: it may yet resolve to a compliant value.

// controlAttrs returns one control's attributes and its path, or false when the
// practitioner did not configure it.
func controlAttrs(ctx context.Context, controls basetypes.ObjectValue, name string) (map[string]attr.Value, path.Path, bool) {
	at := path.Root("controls").AtName(name)
	v, ok := controls.Attributes()[name]
	if !ok {
		return nil, at, false
	}
	attrs, ok := nestedAttrs(ctx, v)
	return attrs, at, ok
}

// nestedAttrs reads a sub-object, or false when it is absent or not yet known.
func nestedAttrs(ctx context.Context, v attr.Value) (map[string]attr.Value, bool) {
	o, ok := v.(basetypes.ObjectValuable)
	if !ok || v == nil || v.IsNull() || v.IsUnknown() {
		return nil, false
	}
	obj, d := o.ToObjectValue(ctx)
	if d.HasError() {
		return nil, false
	}
	return obj.Attributes(), true
}

// forEachElement calls fn for every known object in a list, skipping the list
// entirely when it is not yet known.
func forEachElement(ctx context.Context, v attr.Value, fn func(int, map[string]attr.Value)) {
	l, ok := v.(basetypes.ListValue)
	if !ok || l.IsNull() || l.IsUnknown() {
		return
	}
	for i, e := range l.Elements() {
		if attrs, ok := nestedAttrs(ctx, e); ok {
			fn(i, attrs)
		}
	}
}

// isPresent fires a rule because something is there. An unknown is not.
func isPresent(v attr.Value) bool {
	if v == nil || v.IsNull() || v.IsUnknown() {
		return false
	}
	if n, ok := listLength(v); ok {
		return n > 0
	}
	return true
}

// isEmpty fires a rule because something is not there. Not the negation of
// isPresent: an unknown is neither.
func isEmpty(v attr.Value) bool {
	if v == nil || v.IsNull() {
		return true
	}
	if v.IsUnknown() {
		return false
	}
	if n, ok := listLength(v); ok {
		return n == 0
	}
	return false
}

func isNullFor(v attr.Value) bool { return v == nil || v.IsNull() }

func isUnknown(v attr.Value) bool { return v != nil && v.IsUnknown() }

func knownString(v attr.Value) (string, bool) {
	s, ok := v.(basetypes.StringValue)
	if !ok || s.IsNull() || s.IsUnknown() {
		return "", false
	}
	return s.ValueString(), true
}

func knownBool(v attr.Value) (bool, bool) {
	b, ok := v.(basetypes.BoolValue)
	if !ok || b.IsNull() || b.IsUnknown() {
		return false, false
	}
	return b.ValueBool(), true
}

func knownInt(v attr.Value) (int64, bool) {
	n, ok := v.(basetypes.Int64Value)
	if !ok || n.IsNull() || n.IsUnknown() {
		return 0, false
	}
	return n.ValueInt64(), true
}

// Counts entries whatever they hold; false when the value is not a collection
// or is not yet known. Controls use lists, scope uses sets, and both reach
// here.
func listLength(v attr.Value) (int, bool) {
	switch c := v.(type) {
	case basetypes.ListValue:
		if c.IsUnknown() {
			return 0, false
		}
		return len(c.Elements()), true
	case basetypes.SetValue:
		if c.IsUnknown() {
			return 0, false
		}
		return len(c.Elements()), true
	}
	return 0, false
}

func contains(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}

func isJSONObject(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	// Decoded into any: null unmarshals into a map without error.
	var out any
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return false
	}
	_, ok := out.(map[string]any)
	return ok
}

// The API stores the desktop rules first, then the mobile ones.
func validateRequestDesktopMobileSite(ctx context.Context, controls basetypes.ObjectValue, diags *diag.Diagnostics) {
	c, at, ok := controlAttrs(ctx, controls, "request_desktop_mobile_site")
	if !ok {
		return
	}
	seenMobile := false
	forEachElement(ctx, c["rules"], func(i int, rule map[string]attr.Value) {
		mode, known := knownString(rule["mode"])
		switch {
		case known && mode == "mobile":
			seenMobile = true
		case known && mode == "desktop" && seenMobile:
			diags.AddAttributeError(at.AtName("rules").AtListIndex(i), "Value stored differently",
				"The API stores request_desktop_mobile_site.rules with every desktop rule before the "+
					"mobile ones, so this order would not match the configuration after apply. "+
					"List the desktop rules first.")
		}
	})
}

func storedAsUnset(at path.Path, what, remove string, diags *diag.Diagnostics) {
	diags.AddAttributeError(at, "Value stored as unset",
		"The API stores "+what+" as unset, so it would not match this configuration after apply. "+
			"Remove "+remove+" to get the same result.")
}

func allNull(attrs map[string]attr.Value) bool {
	for _, v := range attrs {
		if v != nil && !v.IsNull() {
			return false
		}
	}
	return true
}
