// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
)

// Each control is its own code now, so each check gets a violating case and a
// passing case of its own; one control's tests no longer cover another's copy.

// summaries returns the sorted error summaries, which pin which check fired.
func summaries(t *testing.T, controls basetypes.ObjectValue) []string {
	t.Helper()
	var diags diag.Diagnostics
	validateControls(context.Background(), controls, &diags)
	out := []string{}
	for _, e := range diags.Errors() {
		out = append(out, e.Summary())
	}
	slices.Sort(out)
	return out
}

type controlCase struct {
	control string
	set     map[string]attr.Value
	want    []string
}

func runControlCases(t *testing.T, cases map[string]controlCase) {
	t.Helper()
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := append([]string{}, tc.want...)
			slices.Sort(want)
			if got := summaries(t, oneControl(t, tc.control, tc.set)); !slices.Equal(got, want) {
				t.Errorf("errors = %q, want %q", got, want)
			}
		})
	}
}

func TestValidateModeGatedControls(t *testing.T) {
	t.Parallel()

	message := listOf(t, []map[string]attr.Value{{
		"title": types.StringValue("t"), "description": types.StringValue("d"),
	}}, "admin_messages", "messages")
	sidebarShortcuts := listOf(t, []map[string]attr.Value{{}}, "sidebar", "shortcuts")
	managedShortcuts := listOf(t, []map[string]attr.Value{{}}, "managed_shortcuts", "shortcuts")

	runControlCases(t, map[string]controlCase{
		"admin_messages enabled without messages": {"admin_messages", map[string]attr.Value{
			"mode": types.StringValue("enabled"),
		}, []string{"Missing messages"}},
		"admin_messages enabled with messages": {"admin_messages", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "messages": message,
		}, nil},
		"admin_messages disabled with messages": {"admin_messages", map[string]attr.Value{
			"mode": types.StringValue("disabled"), "messages": message,
		}, []string{"Unused messages"}},
		"admin_messages disabled alone": {"admin_messages", map[string]attr.Value{
			"mode": types.StringValue("disabled"),
		}, nil},

		"sidebar disable with shortcuts": {"sidebar", map[string]attr.Value{
			"action": types.StringValue("disable"), "shortcuts": sidebarShortcuts,
		}, []string{"Unused shortcuts"}},
		"sidebar enable with shortcuts": {"sidebar", map[string]attr.Value{
			"action": types.StringValue("enable"), "shortcuts": sidebarShortcuts,
		}, nil},
		"sidebar disable alone": {"sidebar", map[string]attr.Value{
			"action": types.StringValue("disable"),
		}, nil},

		"brand_color custom without color": {"brand_color", map[string]attr.Value{
			"mode": types.StringValue("custom"),
		}, []string{"Missing color"}},
		"brand_color custom with color": {"brand_color", map[string]attr.Value{
			"mode": types.StringValue("custom"), "color": types.StringValue("#102A43"),
		}, nil},
		"brand_color default with color": {"brand_color", map[string]attr.Value{
			"mode": types.StringValue("default"), "color": types.StringValue("#102A43"),
		}, []string{"Unused color"}},
		"brand_color default alone": {"brand_color", map[string]attr.Value{
			"mode": types.StringValue("default"),
		}, nil},

		"browser_icon setBrowserIcon without id": {"browser_icon", map[string]attr.Value{
			"mode": types.StringValue("setBrowserIcon"),
		}, []string{"Missing browser_icon_id"}},
		"browser_icon setBrowserIcon with id": {"browser_icon", map[string]attr.Value{
			"mode": types.StringValue("setBrowserIcon"), "browser_icon_id": types.StringValue("x"),
		}, nil},
		"browser_icon usePrismaBrowserIcon with id": {"browser_icon", map[string]attr.Value{
			"mode": types.StringValue("usePrismaBrowserIcon"), "browser_icon_id": types.StringValue("x"),
		}, []string{"Unused browser_icon_id"}},
		"browser_icon usePrismaBrowserIcon alone": {"browser_icon", map[string]attr.Value{
			"mode": types.StringValue("usePrismaBrowserIcon"),
		}, nil},

		"company_logo setCompanyLogo without id": {"company_logo", map[string]attr.Value{
			"mode": types.StringValue("setCompanyLogo"),
		}, []string{"Missing company_logo_id"}},
		"company_logo setCompanyLogo with id": {"company_logo", map[string]attr.Value{
			"mode": types.StringValue("setCompanyLogo"), "company_logo_id": types.StringValue("x"),
		}, nil},
		"company_logo noCompanyLogo with id": {"company_logo", map[string]attr.Value{
			"mode": types.StringValue("noCompanyLogo"), "company_logo_id": types.StringValue("x"),
		}, []string{"Unused company_logo_id"}},
		"company_logo noCompanyLogo alone": {"company_logo", map[string]attr.Value{
			"mode": types.StringValue("noCompanyLogo"),
		}, nil},

		"custom_browser_preferences enabled without preferences": {"custom_browser_preferences", map[string]attr.Value{
			"mode": types.StringValue("enabled"),
		}, []string{"Missing preferences"}},
		"custom_browser_preferences disabled with preferences": {"custom_browser_preferences", map[string]attr.Value{
			"mode": types.StringValue("disabled"), "preferences": types.StringValue(`{"a":1}`),
		}, []string{"Unused preferences"}},
		"custom_browser_preferences disabled alone": {"custom_browser_preferences", map[string]attr.Value{
			"mode": types.StringValue("disabled"),
		}, nil},

		"custom_profile_preferences enabled without preferences": {"custom_profile_preferences", map[string]attr.Value{
			"mode": types.StringValue("enabled"),
		}, []string{"Missing preferences"}},
		"custom_profile_preferences enabled with preferences": {"custom_profile_preferences", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "preferences": types.StringValue(`{"a":1}`),
		}, nil},
		"custom_profile_preferences disabled with preferences": {"custom_profile_preferences", map[string]attr.Value{
			"mode": types.StringValue("disabled"), "preferences": types.StringValue(`{"a":1}`),
		}, []string{"Unused preferences"}},
		"custom_profile_preferences disabled alone": {"custom_profile_preferences", map[string]attr.Value{
			"mode": types.StringValue("disabled"),
		}, nil},

		"home_page customUrl without url": {"home_page", map[string]attr.Value{
			"mode": types.StringValue("customUrl"),
		}, []string{"Missing custom_url"}},
		"home_page customUrl with url": {"home_page", map[string]attr.Value{
			"mode": types.StringValue("customUrl"), "custom_url": types.StringValue("https://e.com"),
		}, nil},
		"home_page default alone": {"home_page", map[string]attr.Value{
			"mode": types.StringValue("default"),
		}, nil},

		"managed_shortcuts setShortcuts without shortcuts": {"managed_shortcuts", map[string]attr.Value{
			"mode": types.StringValue("setShortcuts"),
		}, []string{"Missing shortcuts"}},
		"managed_shortcuts setShortcuts with shortcuts": {"managed_shortcuts", map[string]attr.Value{
			"mode": types.StringValue("setShortcuts"), "shortcuts": managedShortcuts,
		}, nil},
		"managed_shortcuts noShortcuts with shortcuts": {"managed_shortcuts", map[string]attr.Value{
			"mode": types.StringValue("noShortcuts"), "shortcuts": managedShortcuts,
		}, []string{"Unused shortcuts"}},
		"managed_shortcuts noShortcuts alone": {"managed_shortcuts", map[string]attr.Value{
			"mode": types.StringValue("noShortcuts"),
		}, nil},

		"new_tab_page customUrl without url": {"new_tab_page", map[string]attr.Value{
			"page_type": types.StringValue("customUrl"),
		}, []string{"Missing custom_url"}},
		"new_tab_page customUrl with url": {"new_tab_page", map[string]attr.Value{
			"page_type": types.StringValue("customUrl"), "custom_url": types.StringValue("https://e.com"),
		}, nil},
		"new_tab_page default with url": {"new_tab_page", map[string]attr.Value{
			"page_type": types.StringValue("default"), "custom_url": types.StringValue("https://e.com"),
		}, []string{"Unused custom_url"}},
		"new_tab_page default alone": {"new_tab_page", map[string]attr.Value{
			"page_type": types.StringValue("default"),
		}, nil},

		"internal_network_detection disabled with host_detection": {"internal_network_detection", map[string]attr.Value{
			"action": types.StringValue("disabled"),
			"host_detection": sub(t, map[string]attr.Value{
				"fqdn":                  types.StringValue("e.com"),
				"expected_ip_addresses": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("10.0.0.1")}),
			}, "internal_network_detection", "host_detection"),
		}, []string{"Unused host_detection"}},
		"internal_network_detection disabled alone": {"internal_network_detection", map[string]attr.Value{
			"action": types.StringValue("disabled"),
		}, nil},

		"profile_sync disabled with sync_types": {"profile_sync", map[string]attr.Value{
			"mode":       types.StringValue("disabled"),
			"sync_types": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("bookmarks")}),
		}, []string{"Unused sync setting"}},
		"profile_sync disabled alone": {"profile_sync", map[string]attr.Value{
			"mode": types.StringValue("disabled"),
		}, nil},
	})
}

func TestValidateRuleListControls(t *testing.T) {
	t.Parallel()

	origins := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("https://e.com")})
	autoLaunchRule := listOf(t, []map[string]attr.Value{{
		"protocol": types.StringValue("msteams"), "allowed_origins": origins,
	}}, "auto_launch_external_applications", "rules")
	certRule := listOf(t, []map[string]attr.Value{{
		"url_patterns": origins,
		"filter": sub(t, map[string]attr.Value{
			"issuer": sub(t, map[string]attr.Value{"common_name": types.StringValue("c")},
				"automatic_client_certificate_selection", "rules", "filter", "issuer"),
		}, "automatic_client_certificate_selection", "rules", "filter"),
	}}, "automatic_client_certificate_selection", "rules")
	override := listOf(t, []map[string]attr.Value{{
		"trigger": types.StringValue("Account Protection | Failed Login"), "title": types.StringValue("t"),
	}}, "custom_texts", "overrides")
	policy := listOf(t, []map[string]attr.Value{{
		"policy": types.StringValue("X"), "value": types.StringValue("true"),
	}}, "enterprise_browser_policies", "policies")

	runControlCases(t, map[string]controlCase{
		"auto launch bypassPrompt without rules": {"auto_launch_external_applications", map[string]attr.Value{
			"action": types.StringValue("bypassPrompt"),
		}, []string{"Missing rules"}},
		"auto launch alwaysPromptUser with rules": {"auto_launch_external_applications", map[string]attr.Value{
			"action": types.StringValue("alwaysPromptUser"), "rules": autoLaunchRule,
		}, []string{"Unused rules"}},
		"auto launch alwaysPromptUser alone": {"auto_launch_external_applications", map[string]attr.Value{
			"action": types.StringValue("alwaysPromptUser"),
		}, nil},

		"cert selection enable without rules": {"automatic_client_certificate_selection", map[string]attr.Value{
			"action": types.StringValue("enable"),
		}, []string{"Missing rules"}},
		"cert selection enable with rules": {"automatic_client_certificate_selection", map[string]attr.Value{
			"action": types.StringValue("enable"), "rules": certRule,
		}, nil},
		"cert selection disable with rules": {"automatic_client_certificate_selection", map[string]attr.Value{
			"action": types.StringValue("disable"), "rules": certRule,
		}, []string{"Unused rules"}},
		"cert selection disable alone": {"automatic_client_certificate_selection", map[string]attr.Value{
			"action": types.StringValue("disable"),
		}, nil},

		"custom_texts customizeTexts without overrides": {"custom_texts", map[string]attr.Value{
			"mode": types.StringValue("customizeTexts"),
		}, []string{"Missing overrides"}},
		"custom_texts customizeTexts with overrides": {"custom_texts", map[string]attr.Value{
			"mode": types.StringValue("customizeTexts"), "overrides": override,
		}, nil},
		"custom_texts useDefaultTexts with overrides": {"custom_texts", map[string]attr.Value{
			"mode": types.StringValue("useDefaultTexts"), "overrides": override,
		}, []string{"Unused overrides"}},
		"custom_texts useDefaultTexts alone": {"custom_texts", map[string]attr.Value{
			"mode": types.StringValue("useDefaultTexts"),
		}, nil},

		"enterprise policies enabled without policies": {"enterprise_browser_policies", map[string]attr.Value{
			"mode": types.StringValue("enabled"),
		}, []string{"Missing policies"}},
		"enterprise policies enabled with policies": {"enterprise_browser_policies", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "policies": policy,
		}, nil},
		"enterprise policies disabled with policies": {"enterprise_browser_policies", map[string]attr.Value{
			"mode": types.StringValue("disabled"), "policies": policy,
		}, []string{"Unused policies"}},
		"enterprise policies disabled alone": {"enterprise_browser_policies", map[string]attr.Value{
			"mode": types.StringValue("disabled"),
		}, nil},
	})
}

func TestValidateBackgroundImagePerMode(t *testing.T) {
	t.Parallel()

	runControlCases(t, map[string]controlCase{
		"defaultBackground alone": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("defaultBackground"),
		}, nil},
		"defaultBackground with background_image_id": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("defaultBackground"), "background_image_id": types.StringValue("x"),
		}, []string{"Unused background setting"}},
		"defaultBackground with background_color": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("defaultBackground"), "background_color": types.StringValue("#102A43"),
		}, []string{"Unused background setting"}},
		"defaultBackground with filter mode": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("defaultBackground"), "background_image_filter_mode": types.StringValue("custom"),
		}, []string{"Unused background setting"}},
		"defaultBackground with filter color": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("defaultBackground"), "background_image_filter_color": types.StringValue("#000000"),
		}, []string{"Unused background setting"}},
		"defaultBackground with filter opacity": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("defaultBackground"), "background_image_filter_opacity": types.StringValue("50"),
		}, []string{"Unused background setting"}},

		"setImage with image id": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setImage"), "background_image_id": types.StringValue("x"),
		}, nil},
		"setImage without image id": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setImage"),
		}, []string{"Missing background setting"}},
		"setImage with background_color": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setImage"), "background_image_id": types.StringValue("x"),
			"background_color": types.StringValue("#102A43"),
		}, []string{"Unused background setting"}},
		"setImage custom filter complete": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setImage"), "background_image_id": types.StringValue("x"),
			"background_image_filter_mode":    types.StringValue("custom"),
			"background_image_filter_color":   types.StringValue("#000000"),
			"background_image_filter_opacity": types.StringValue("50"),
		}, nil},
		"setImage custom filter without color": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setImage"), "background_image_id": types.StringValue("x"),
			"background_image_filter_mode":    types.StringValue("custom"),
			"background_image_filter_opacity": types.StringValue("50"),
		}, []string{"Missing filter setting"}},
		"setImage filter opacity without custom filter mode": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setImage"), "background_image_id": types.StringValue("x"),
			"background_image_filter_opacity": types.StringValue("50"),
		}, []string{"Unused filter setting"}},

		"setFillColor with background_image_id": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setFillColor"), "background_color": types.StringValue("#102A43"),
			"background_image_id": types.StringValue("x"),
		}, []string{"Unused background setting"}},
		"setFillColor with filter mode": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setFillColor"), "background_color": types.StringValue("#102A43"),
			"background_image_filter_mode": types.StringValue("default"),
		}, []string{"Unused background setting"}},
		"setFillColor with filter opacity": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setFillColor"), "background_color": types.StringValue("#102A43"),
			"background_image_filter_opacity": types.StringValue("50"),
		}, []string{"Unused background setting"}},
	})
}

func TestValidateNoticeAndSearchProviderUnusedSettings(t *testing.T) {
	t.Parallel()

	runControlCases(t, map[string]controlCase{
		"notice doNotShowNotice alone": {"custom_notice", map[string]attr.Value{
			"action": types.StringValue("doNotShowNotice"),
		}, nil},
		"notice doNotShowNotice with frequency": {"custom_notice", map[string]attr.Value{
			"action": types.StringValue("doNotShowNotice"), "frequency": types.StringValue("onlyOnce"),
		}, []string{"Unused notice setting"}},
		"notice doNotShowNotice with description": {"custom_notice", map[string]attr.Value{
			"action": types.StringValue("doNotShowNotice"), "description": types.StringValue("d"),
		}, []string{"Unused notice setting"}},

		"search provider disable alone": {"default_search_provider", map[string]attr.Value{
			"action": types.StringValue("disable"),
		}, nil},
		"search provider disable with provider_name": {"default_search_provider", map[string]attr.Value{
			"action": types.StringValue("disable"), "provider_name": types.StringValue("Acme"),
		}, []string{"Unused search setting"}},
		"search provider disable with search_url": {"default_search_provider", map[string]attr.Value{
			"action": types.StringValue("disable"), "search_url": types.StringValue("https://acme.test/?q={searchTerms}"),
		}, []string{"Unused search setting"}},
		"search provider built-in with search_url": {"default_search_provider", map[string]attr.Value{
			"action": types.StringValue("enable"), "provider": types.StringValue("Google"),
			"search_url": types.StringValue("https://acme.test/?q={searchTerms}"),
		}, []string{"Unused custom provider setting"}},
	})
}

// Every mode forbids its own subset, and each forbidden field is its own check.
func TestValidateDeploymentUpgradeForbiddenFieldsPerMode(t *testing.T) {
	t.Parallel()

	pinned := sub(t, map[string]attr.Value{
		"mac": types.StringValue("1.0.0"), "windows": types.StringValue("1.0.0"),
	}, "deployment_upgrade", "pinned_versions")
	rollback := sub(t, map[string]attr.Value{
		"mac": types.BoolValue(true), "windows": types.BoolValue(true),
	}, "deployment_upgrade", "force_rollback")
	days := types.Int64Value(7)
	unused := []string{"Unused upgrade setting"}

	runControlCases(t, map[string]controlCase{
		"default with version delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("default"), "version_update_delay_days": days,
		}, nil},
		"default with major delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("default"), "major_release_delay_days": days,
		}, unused},
		"default with patch delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("default"), "patch_delay_days": days,
		}, unused},
		"default with pinned versions": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("default"), "pinned_versions": pinned,
		}, unused},

		"lts alone": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("lts"),
		}, nil},
		"lts with version delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("lts"), "version_update_delay_days": days,
		}, unused},
		"lts with pinned versions": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("lts"), "pinned_versions": pinned,
		}, unused},
		"lts with force_rollback": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("lts"), "force_rollback": rollback,
		}, unused},

		"pinned with force_rollback": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("pinned"), "pinned_versions": pinned, "force_rollback": rollback,
		}, nil},
		"pinned with version delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("pinned"), "pinned_versions": pinned, "version_update_delay_days": days,
		}, unused},
		"pinned with major delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("pinned"), "pinned_versions": pinned, "major_release_delay_days": days,
		}, unused},
		"pinned with patch delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("pinned"), "pinned_versions": pinned, "patch_delay_days": days,
		}, unused},

		"noUpdates alone": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("noUpdates"),
		}, nil},
		"noUpdates with version delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("noUpdates"), "version_update_delay_days": days,
		}, unused},
		"noUpdates with major delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("noUpdates"), "major_release_delay_days": days,
		}, unused},
		"noUpdates with patch delay": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("noUpdates"), "patch_delay_days": days,
		}, unused},
		"noUpdates with pinned versions": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("noUpdates"), "pinned_versions": pinned,
		}, unused},
		"noUpdates with force_rollback": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("noUpdates"), "force_rollback": rollback,
		}, unused},
	})
}

// Each of the eight steps is written out separately, so each is tested separately.
func TestValidateOnboardingWizardEachStep(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	step := func(name string, set map[string]attr.Value) attr.Value {
		return sub(t, set, "onboarding_wizard", "steps", name)
	}
	// All steps present with enabled set (welcome on), then one step replaced or removed.
	stepsWith := func(name string, replacement attr.Value) attr.Value {
		set := map[string]attr.Value{}
		for n := range (gen.StepsValue{}).AttributeTypes(ctx) {
			set[n] = step(n, map[string]attr.Value{"enabled": types.BoolValue(n == "welcome")})
		}
		if replacement == nil {
			delete(set, name)
		} else {
			set[name] = replacement
		}
		return sub(t, set, "onboarding_wizard", "steps")
	}

	cases := map[string]controlCase{}
	for name := range (gen.StepsValue{}).AttributeTypes(ctx) {
		// Turning welcome off as well would add "No step enabled" to the passing case.
		enabledValue := types.BoolValue(name != "customize")
		cases[name+" missing"] = controlCase{"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true), "steps": stepsWith(name, nil),
		}, []string{"Missing step"}}
		cases[name+" without enabled"] = controlCase{"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true), "steps": stepsWith(name, step(name, map[string]attr.Value{})),
		}, []string{"Missing step setting"}}
		cases[name+" with enabled"] = controlCase{"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps":   stepsWith(name, step(name, map[string]attr.Value{"enabled": enabledValue})),
		}, nil}
	}
	link := func(set map[string]attr.Value) attr.Value {
		return sub(t, set, "onboarding_wizard", "steps", "welcome", "link")
	}
	cases["welcome link without label"] = controlCase{"onboarding_wizard", map[string]attr.Value{
		"enabled": types.BoolValue(true),
		"steps": stepsWith("welcome", step("welcome", map[string]attr.Value{
			"enabled": types.BoolValue(true), "link": link(map[string]attr.Value{"url": types.StringValue("https://e.com")}),
		})),
	}, []string{"Missing link setting"}}
	cases["welcome link complete"] = controlCase{"onboarding_wizard", map[string]attr.Value{
		"enabled": types.BoolValue(true),
		"steps": stepsWith("welcome", step("welcome", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"link":    link(map[string]attr.Value{"label": types.StringValue("Docs"), "url": types.StringValue("https://e.com")}),
		})),
	}, nil}

	runControlCases(t, cases)
}
