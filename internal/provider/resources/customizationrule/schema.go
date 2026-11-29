// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.CustomizationRuleResourceSchema(ctx)

	// Each of these is set by the handler only when a value is stored, and no
	// default is applied on write — so an omitted one is absent from the
	// response every time. Computed would claim otherwise and leave the plan
	// holding an unknown nothing ever resolves. Read out of the cloud-apps
	// ToDTO for each control:
	//
	//	theme_color.go    if dbo.Color != "" { out.Color.SetTo(...) }
	//	brand_color.go    if dbo.Color != "" { out.Color = ... }
	//	new_tab_page.go   if dbo.URL != ""   { out.CustomUrl.SetTo(...) }
	core.Optional(&s,
		"controls.theme_color.color",
		"controls.brand_color.color",
		"controls.new_tab_page.custom_url",
	)

	// The spec says at least one rule, but the API accepts and returns [] and the
	// baseline rule carries it, so importing that rule would fail its own validator.
	controls, _ := s.Attributes["controls"].(schema.SingleNestedAttribute)
	requestDesktopMobileSite, _ := controls.Attributes["request_desktop_mobile_site"].(schema.SingleNestedAttribute)
	rules, _ := requestDesktopMobileSite.Attributes["rules"].(schema.ListNestedAttribute)
	rules.Validators = []validator.List{listvalidator.SizeAtMost(1000)}
	requestDesktopMobileSite.Attributes["rules"] = rules

	// Returned only when sent, so Computed would leave an omitted one unknown at apply.
	core.Optional(&s,
		"controls.admin_messages.messages",
		"controls.admin_messages.messages.external_link",
		"controls.admin_messages.messages.external_link_name",

		"controls.auto_launch_external_applications.rules",

		"controls.automatic_client_certificate_selection.rules",

		"controls.background_image.background_color",
		"controls.background_image.background_image_filter_color",
		"controls.background_image.background_image_filter_mode",
		"controls.background_image.background_image_filter_opacity",
		"controls.background_image.background_image_id",
		"controls.background_image.page_mode",

		"controls.browser_icon.browser_icon_id",

		"controls.company_logo.company_logo_id",

		"controls.company_name.name",

		"controls.custom_browser_preferences.preferences",

		"controls.custom_notice.description",
		"controls.custom_notice.frequency",
		"controls.custom_notice.title",

		"controls.custom_profile_preferences.preferences",

		"controls.custom_texts.overrides",

		"controls.default_search_provider.provider",
		"controls.default_search_provider.provider_name",
		"controls.default_search_provider.search_url",

		"controls.deployment_upgrade.force_rollback",
		"controls.deployment_upgrade.major_release_delay_days",
		"controls.deployment_upgrade.patch_delay_days",
		"controls.deployment_upgrade.pinned_versions",
		"controls.deployment_upgrade.version_update_delay_days",

		"controls.enterprise_browser_policies.policies",

		"controls.home_page.custom_url",

		"controls.identity_provider_synced_shortcuts.idp_apps_provider_id",
		"controls.identity_provider_synced_shortcuts.idp_provider",

		"controls.internal_network_detection.host_detection",

		"controls.managed_shortcuts.shortcuts",
		"controls.managed_shortcuts.shortcuts.shortcut_icon_id",

		"controls.onboarding_wizard.steps.welcome.description",
		"controls.onboarding_wizard.steps.welcome.link",
		"controls.onboarding_wizard.steps.welcome.title",

		"controls.profile_sync.sync_mode",
		"controls.profile_sync.sync_types",

		"controls.proxy_auto_configuration_pac_file.pac_file_id",

		"controls.search_engine_content_filtering.engines",

		"controls.sidebar.shortcuts",
		"controls.sidebar.shortcuts.shortcut_icon_id",

		"controls.web_app_force_list.web_apps.create_desktop_shortcut",
		"controls.web_app_force_list.web_apps.display_name",
		"controls.web_app_force_list.web_apps.fallback_name",
		"controls.web_app_force_list.web_apps.install_as_shortcut",
		"controls.web_app_force_list.web_apps.launch_container",
		"controls.web_app_force_list.web_apps.web_app_icon",
		"controls.web_app_force_list.web_apps.web_app_icon.web_app_icon_id",
	)

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}
