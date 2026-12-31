// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	fwschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/datasource_customization_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_customization_rule"
)

// TestSchema runs the schema lint and, in doing so, the overrides in schema.go —
// core.Optional and friends panic on a path that no longer resolves, so a field
// renamed in the spec fails here rather than silently disabling an override.
//
// No credentials needed: this runs on every pull request.
func TestSchema(t *testing.T) {
	t.Parallel()
	testkit.AssertSchema(t, Schema(context.Background()))
}

// The tfsdk tags in types.go have to match the schema's attribute set exactly,
// in both directions, or reflection fails at runtime with "Struct defines
// fields not found in object" — or the reverse. Converting an empty Controls
// against each schema's attribute types exercises every tag at once, so a
// regenerated schema that adds, drops or renames an attribute fails here
// rather than on someone's first apply.
func TestControlTagsMatchSchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if _, d := types.ObjectValueFrom(ctx, gen.ControlsValue{}.AttributeTypes(ctx), &Controls{}); d.HasError() {
		for _, e := range d.Errors() {
			t.Errorf("resource controls: %s: %s", e.Summary(), e.Detail())
		}
	}
	if _, d := types.ObjectValueFrom(ctx, dsgen.ControlsValue{}.AttributeTypes(ctx), &Controls{}); d.HasError() {
		for _, e := range d.Errors() {
			t.Errorf("datasource controls: %s: %s", e.Summary(), e.Detail())
		}
	}
}

// Every attribute core.Optional corrects. Deleting one from schema.go would
// otherwise plan an unknown nothing ever resolves, or keep a removed value.
func TestGenuinelyOptionalAttributes(t *testing.T) {
	t.Parallel()
	s := Schema(context.Background())

	notComputed := []string{
		// The GET returns "" for an unset description, which state maps to null, so Computed would plan it unknown.
		"description",

		// Each of these is set by the handler only when a value is stored, and no
		// default is applied on write — so an omitted one is absent from the
		// response every time. Computed would claim otherwise and leave the plan
		// holding an unknown nothing ever resolves. Read out of the cloud-apps
		// ToDTO for each control:
		//
		//	theme_color.go    if dbo.Color != "" { out.Color.SetTo(...) }
		//	brand_color.go    if dbo.Color != "" { out.Color = ... }
		//	new_tab_page.go   if dbo.URL != ""   { out.CustomUrl.SetTo(...) }
		"controls.theme_color.color",
		"controls.brand_color.color",
		"controls.new_tab_page.custom_url",

		// Returned only when sent, so Computed would leave an omitted one unknown at apply.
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
		"controls.company_logo.dark_mode_logo.company_logo_id",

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
	}
	for _, p := range notComputed {
		if testkit.Attribute(t, s, p).IsComputed() {
			t.Errorf("%s is Computed: the handler only returns it when a value is stored, "+
				"so Computed leaves the plan holding an unknown", p)
		}
	}
}

// The API accepts and returns an empty request_desktop_mobile_site.rules, so the
// schema must too, or importing the baseline rule fails validation.
func TestRequestDesktopMobileSiteRulesMayBeEmpty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	controls, ok := Schema(ctx).Attributes["controls"].(fwschema.SingleNestedAttribute)
	if !ok {
		t.Fatal("controls is not a single nested attribute")
	}
	requestDesktopMobileSite, ok := controls.Attributes["request_desktop_mobile_site"].(fwschema.SingleNestedAttribute)
	if !ok {
		t.Fatal("controls.request_desktop_mobile_site is not a single nested attribute")
	}
	rules, ok := requestDesktopMobileSite.Attributes["rules"].(fwschema.ListNestedAttribute)
	if !ok {
		t.Fatal("controls.request_desktop_mobile_site.rules is not a list nested attribute")
	}
	// A failed lookup in schema.go would write an empty attribute back over rules, so check its fields survived.
	if _, ok := rules.NestedObject.Attributes["domain"]; !ok {
		t.Fatal(`Attribute "controls.request_desktop_mobile_site.rules.domain" doesn't exist`)
	}
	if _, ok := rules.NestedObject.Attributes["mode"]; !ok {
		t.Fatal(`Attribute "controls.request_desktop_mobile_site.rules.mode" doesn't exist`)
	}

	empty := types.ListValueMust(rules.NestedObject.Type(), []attr.Value{})
	resp := &validator.ListResponse{}
	for _, v := range rules.Validators {
		v.ValidateList(ctx, validator.ListRequest{Path: path.Root("rules"), ConfigValue: empty}, resp)
	}
	if resp.Diagnostics.HasError() {
		t.Fatalf("rules = [] was rejected: %v", resp.Diagnostics.Errors())
	}

	// The spec caps the list at 500, and only the generated validator enforces it.
	element := rules.NestedObject.Type().ValueType(ctx)
	tooMany := types.ListValueMust(rules.NestedObject.Type(), slices.Repeat([]attr.Value{element}, 501))
	resp = &validator.ListResponse{}
	for _, v := range rules.Validators {
		v.ValidateList(ctx, validator.ListRequest{Path: path.Root("rules"), ConfigValue: tooMany}, resp)
	}
	if !resp.Diagnostics.HasError() {
		t.Fatal("rules with 501 items was accepted, want the spec's cap of 500")
	}
}

func TestDescriptionRejectsEmpty(t *testing.T) {
	ctx := context.Background()
	description, ok := testkit.Attribute(t, Schema(ctx), "description").(fwschema.StringAttribute)
	if !ok {
		t.Fatal("description is not a string attribute")
	}

	var resp validator.StringResponse
	for _, v := range description.Validators {
		v.ValidateString(ctx, validator.StringRequest{ConfigValue: types.StringValue("")}, &resp)
	}

	if !resp.Diagnostics.HasError() {
		t.Error(`description = "" should be rejected`)
	}
}
