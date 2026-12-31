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

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_customization_rule"
)

// oneControl builds a controls object holding one configured control.
func oneControl(t *testing.T, name string, set map[string]attr.Value) basetypes.ObjectValue {
	t.Helper()
	ctx := context.Background()
	ctlTypes := gen.ControlsValue{}.AttributeTypes(ctx)

	attrs := make(map[string]attr.Value, len(ctlTypes))
	for n, ty := range ctlTypes {
		v, err := ty.ValueFromTerraform(ctx, tftypesNull(t, ty))
		if err != nil {
			t.Fatalf("null %s: %s", n, err)
		}
		attrs[n] = v
	}
	attrs[name] = object(t, ctlTypes[name], set)
	return types.ObjectValueMust(ctlTypes, attrs)
}

// sub builds a nested object under a control, by dotted path.
func sub(t *testing.T, set map[string]attr.Value, path ...string) attr.Value {
	t.Helper()
	return object(t, attrTypeOf(t, path...), set)
}

// unknownOf is the typed unknown for the named attribute.
func unknownOf(t *testing.T, path ...string) attr.Value {
	t.Helper()
	ty := attrTypeOf(t, path...)
	v, err := ty.ValueFromTerraform(context.Background(), tftypesUnknown(t, ty))
	if err != nil {
		t.Fatalf("unknown %v: %s", path, err)
	}
	return v
}

// listOf builds a list of objects of the named attribute's element type.
func listOf(t *testing.T, elements []map[string]attr.Value, path ...string) attr.Value {
	t.Helper()
	lt, ok := attrTypeOf(t, path...).(basetypes.ListType)
	if !ok {
		t.Fatalf("%v is not a list", path)
	}
	out := make([]attr.Value, 0, len(elements))
	for _, e := range elements {
		out = append(out, object(t, lt.ElemType, e))
	}
	return types.ListValueMust(lt.ElemType, out)
}

func errs(t *testing.T, controls basetypes.ObjectValue) int {
	t.Helper()
	var diags diag.Diagnostics
	validateControls(context.Background(), controls, &diags)
	return len(diags.Errors())
}

func TestValidateControlsIgnoresAbsentAndUnknown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ctlTypes := gen.ControlsValue{}.AttributeTypes(ctx)

	for name, controls := range map[string]basetypes.ObjectValue{
		"no controls block": types.ObjectNull(ctlTypes),
		"not yet known":     types.ObjectUnknown(ctlTypes),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, controls); got != 0 {
				t.Errorf("errors = %d, want 0", got)
			}
		})
	}
}

// The repeating shape: required under one discriminator value, forbidden
// under another.
func TestValidateGatedAttributes(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    int
	}{
		"theme_color custom with colour": {"theme_color", map[string]attr.Value{
			"mode": types.StringValue("custom"), "color": types.StringValue("#102A43"),
		}, 0},
		"theme_color custom without colour": {"theme_color", map[string]attr.Value{
			"mode": types.StringValue("custom"),
		}, 1},
		"theme_color userChoice with colour": {"theme_color", map[string]attr.Value{
			"mode": types.StringValue("userChoice"), "color": types.StringValue("#102A43"),
		}, 1},
		"company_name setName without name": {"company_name", map[string]attr.Value{
			"mode": types.StringValue("setName"),
		}, 1},
		"company_name noName with name": {"company_name", map[string]attr.Value{
			"mode": types.StringValue("noName"), "name": types.StringValue("Acme"),
		}, 1},
		"home_page default with custom_url": {"home_page", map[string]attr.Value{
			"mode": types.StringValue("default"), "custom_url": types.StringValue("https://e.com"),
		}, 1},
		"home_page userChoice with custom_url": {"home_page", map[string]attr.Value{
			"mode": types.StringValue("userChoice"), "custom_url": types.StringValue("https://e.com"),
		}, 1},
		"pac_file setPacFile without id": {"proxy_auto_configuration_pac_file", map[string]attr.Value{
			"mode": types.StringValue("setPacFile"),
		}, 1},
		// noPacFile is in neither list, so nothing fires.
		"pac_file noPacFile with id": {"proxy_auto_configuration_pac_file", map[string]attr.Value{
			"mode": types.StringValue("noPacFile"), "pac_file_id": types.StringValue("x"),
		}, 0},
		"internal_network_detection disabled with agent": {"internal_network_detection", map[string]attr.Value{
			"action": types.StringValue("disabled"), "agent_detection": types.BoolValue(true),
		}, 1},
		"unknown discriminator settles nothing": {"theme_color", map[string]attr.Value{
			"mode": types.StringUnknown(), "color": types.StringValue("#102A43"),
		}, 0},
		"unknown value settles nothing": {"company_name", map[string]attr.Value{
			"mode": types.StringValue("setName"), "name": types.StringUnknown(),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateDeploymentUpgrade(t *testing.T) {
	t.Parallel()

	rollback := func(v bool) attr.Value {
		return sub(t, map[string]attr.Value{
			"mac": types.BoolValue(v), "windows": types.BoolValue(v),
		}, "deployment_upgrade", "force_rollback")
	}
	pinned := sub(t, map[string]attr.Value{
		"mac": types.StringValue("1.0.0"), "windows": types.StringValue("1.0.0"),
	}, "deployment_upgrade", "pinned_versions")

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"default alone": {map[string]attr.Value{"mode": types.StringValue("default")}, 0},
		"default with force_rollback": {map[string]attr.Value{
			"mode": types.StringValue("default"), "force_rollback": rollback(true),
		}, 1},
		"lts with delays": {map[string]attr.Value{
			"mode": types.StringValue("lts"), "patch_delay_days": types.Int64Value(1),
			"major_release_delay_days": types.Int64Value(7),
		}, 0},
		"patch exceeds major": {map[string]attr.Value{
			"mode": types.StringValue("lts"), "patch_delay_days": types.Int64Value(3),
			"major_release_delay_days": types.Int64Value(1),
		}, 1},
		"pinned without versions": {map[string]attr.Value{
			"mode": types.StringValue("pinned"),
		}, 1},
		"pinned with versions": {map[string]attr.Value{
			"mode": types.StringValue("pinned"), "pinned_versions": pinned,
		}, 0},
		"noUpdates with grace period": {map[string]attr.Value{
			"mode": types.StringValue("noUpdates"), "grace_period_hours": types.Int64Value(4),
		}, 1},
		"expedite with zero patch delay": {map[string]attr.Value{
			"mode": types.StringValue("lts"), "patch_delay_days": types.Int64Value(0),
			"major_release_delay_days":           types.Int64Value(7),
			"expedite_critical_security_updates": types.BoolValue(true),
		}, 1},
		"unknown mode settles nothing": {map[string]attr.Value{
			"mode": types.StringUnknown(), "force_rollback": rollback(true),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, "deployment_upgrade", tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateDefaultSearchProvider(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"built-in": {map[string]attr.Value{
			"action": types.StringValue("enable"), "provider": types.StringValue("Google"),
		}, 0},
		"enable without provider": {map[string]attr.Value{
			"action": types.StringValue("enable"),
		}, 1},
		"disable with provider": {map[string]attr.Value{
			"action": types.StringValue("disable"), "provider": types.StringValue("Google"),
		}, 1},
		"custom without name or url": {map[string]attr.Value{
			"action": types.StringValue("enable"), "provider": types.StringValue("Custom"),
		}, 2},
		"custom complete": {map[string]attr.Value{
			"action": types.StringValue("enable"), "provider": types.StringValue("Custom"),
			"provider_name": types.StringValue("Acme"),
			"search_url":    types.StringValue("https://acme.test/?q={searchTerms}"),
		}, 0},
		"built-in with provider_name": {map[string]attr.Value{
			"action": types.StringValue("enable"), "provider": types.StringValue("Google"),
			"provider_name": types.StringValue("Acme"),
		}, 1},
		"unknown provider settles nothing": {map[string]attr.Value{
			"action": types.StringValue("enable"), "provider": types.StringUnknown(),
			"provider_name": types.StringValue("Acme"),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, "default_search_provider", tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateOnboardingWizard(t *testing.T) {
	t.Parallel()

	step := func(name string, set map[string]attr.Value) attr.Value {
		return sub(t, set, "onboarding_wizard", "steps", name)
	}
	// Every step the schema defines, off unless enabled names them. overrides replaces a
	// step outright, or removes it when the value is nil.
	stepsWith := func(enabled map[string]bool, overrides map[string]attr.Value) attr.Value {
		set := map[string]attr.Value{}
		for name := range (gen.StepsValue{}).AttributeTypes(context.Background()) {
			set[name] = step(name, map[string]attr.Value{"enabled": types.BoolValue(enabled[name])})
		}
		for name, v := range overrides {
			if v == nil {
				delete(set, name)
				continue
			}
			set[name] = v
		}
		return sub(t, set, "onboarding_wizard", "steps")
	}
	steps := func(enabled map[string]bool) attr.Value { return stepsWith(enabled, nil) }

	unknownStep := func(name string) attr.Value { return unknownOf(t, "onboarding_wizard", "steps", name) }

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"enabled with one step on": {map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps":   steps(map[string]bool{"welcome": true, "customize": false}),
		}, 0},
		"enabled without steps": {map[string]attr.Value{
			"enabled": types.BoolValue(true),
		}, 1},
		"disabled with steps": {map[string]attr.Value{
			"enabled": types.BoolValue(false),
			"steps":   steps(map[string]bool{"welcome": true}),
		}, 1},
		"disabled alone": {map[string]attr.Value{
			"enabled": types.BoolValue(false),
		}, 0},
		"every step off": {map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps":   steps(map[string]bool{"welcome": false, "customize": false}),
		}, 1},
		"unknown enabled settles nothing": {map[string]attr.Value{
			"enabled": types.BoolUnknown(),
		}, 0},
		// The unknown step may resolve to enabled, so "every step off" is not
		// yet decidable.
		"one step off and one step unknown": {map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": stepsWith(nil, map[string]attr.Value{
				"customize": unknownStep("customize"),
			}),
		}, 0},
		"unknown steps settle nothing": {map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps":   unknownOf(t, "onboarding_wizard", "steps"),
		}, 0},
		// One error for the missing step, not a second "every step off".
		"a step missing": {map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps":   stepsWith(map[string]bool{"welcome": true}, map[string]attr.Value{"mobile": nil}),
		}, 1},
		"a step without enabled": {map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": stepsWith(map[string]bool{"welcome": true}, map[string]attr.Value{
				"mobile": step("mobile", map[string]attr.Value{}),
			}),
		}, 1},
		"welcome link without url": {map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": stepsWith(nil, map[string]attr.Value{
				"welcome": step("welcome", map[string]attr.Value{
					"enabled": types.BoolValue(true),
					"link": sub(t, map[string]attr.Value{"label": types.StringValue("Docs")},
						"onboarding_wizard", "steps", "welcome", "link"),
				}),
			}),
		}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, "onboarding_wizard", tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateExtensionForceInstall(t *testing.T) {
	t.Parallel()

	const id = "abcdefghijklmnopabcdefghijklmnop"
	ext := func(e map[string]attr.Value) attr.Value {
		return listOf(t, []map[string]attr.Value{e}, "extension_force_install", "extensions")
	}

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"web store": {map[string]attr.Value{"extensions": ext(map[string]attr.Value{
			"id": types.StringValue(id), "source": types.StringValue("chromeWebstore"),
		})}, 0},
		"web store with source_url": {map[string]attr.Value{"extensions": ext(map[string]attr.Value{
			"id": types.StringValue(id), "source": types.StringValue("chromeWebstore"),
			"source_url": types.StringValue("https://e.com/x.crx"),
		})}, 1},
		"customURL without source_url": {map[string]attr.Value{"extensions": ext(map[string]attr.Value{
			"id": types.StringValue(id), "source": types.StringValue("customURL"),
		})}, 1},
		"custom_configuration not an object": {map[string]attr.Value{"extensions": ext(map[string]attr.Value{
			"id": types.StringValue(id), "source": types.StringValue("chromeWebstore"),
			"custom_configuration": types.StringValue("[1,2]"),
		})}, 1},
		"custom_configuration null": {map[string]attr.Value{"extensions": ext(map[string]attr.Value{
			"id": types.StringValue(id), "source": types.StringValue("chromeWebstore"),
			"custom_configuration": types.StringValue("null"),
		})}, 1},
		"custom_configuration an object": {map[string]attr.Value{"extensions": ext(map[string]attr.Value{
			"id": types.StringValue(id), "source": types.StringValue("chromeWebstore"),
			"custom_configuration": types.StringValue(`{"a":1}`),
		})}, 0},
		"duplicate id": {map[string]attr.Value{"extensions": listOf(t, []map[string]attr.Value{
			{"id": types.StringValue(id), "source": types.StringValue("chromeWebstore")},
			{"id": types.StringValue(id), "source": types.StringValue("chromeWebstore")},
		}, "extension_force_install", "extensions")}, 1},
		"unknown source settles nothing": {map[string]attr.Value{"extensions": ext(map[string]attr.Value{
			"id": types.StringValue(id), "source": types.StringUnknown(),
		})}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, "extension_force_install", tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateProfileSyncAndStartup(t *testing.T) {
	t.Parallel()

	syncTypes := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("bookmarks")})
	urls := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("https://e.com")})

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    int
	}{
		"sync enabled without sync_mode": {"profile_sync", map[string]attr.Value{
			"mode": types.StringValue("enabled"),
		}, 1},
		"sync disabled with sync_mode": {"profile_sync", map[string]attr.Value{
			"mode": types.StringValue("disabled"), "sync_mode": types.StringValue("syncEverything"),
		}, 1},
		"syncEverything with sync_types": {"profile_sync", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "sync_mode": types.StringValue("syncEverything"),
			"sync_types": syncTypes,
		}, 1},
		"customizeSync without sync_types": {"profile_sync", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "sync_mode": types.StringValue("customizeSync"),
		}, 1},
		"customizeSync with sync_types": {"profile_sync", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "sync_mode": types.StringValue("customizeSync"),
			"sync_types": syncTypes,
		}, 0},
		"startup openUrls without urls": {"on_browser_startup", map[string]attr.Value{
			"action": types.StringValue("openUrls"), "urls_to_open": types.ListValueMust(types.StringType, nil),
		}, 1},
		"startup openUrls with urls": {"on_browser_startup", map[string]attr.Value{
			"action": types.StringValue("openUrls"), "urls_to_open": urls,
		}, 0},
		"startup openNewTabPage with urls": {"on_browser_startup", map[string]attr.Value{
			"action": types.StringValue("openNewTabPage"), "urls_to_open": urls,
		}, 1},
		"startup restore-and-open with urls": {"on_browser_startup", map[string]attr.Value{
			"action": types.StringValue("restorePreviousSessionAndOpenUrls"), "urls_to_open": urls,
		}, 0},
		"startup unknown urls settle nothing": {"on_browser_startup", map[string]attr.Value{
			"action": types.StringValue("openUrls"), "urls_to_open": types.ListUnknown(types.StringType),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateBackgroundImageAndNotice(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    int
	}{
		"bg defaultBackground with page_mode": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("defaultBackground"), "page_mode": types.StringValue("dark"),
		}, 1},
		"bg setFillColor without colour": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setFillColor"),
		}, 1},
		"bg setFillColor with colour": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setFillColor"), "background_color": types.StringValue("#102A43"),
		}, 0},
		"bg filter colour without custom filter mode": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setImage"), "background_image_id": types.StringValue("x"),
			"background_image_filter_color": types.StringValue("#000000"),
		}, 1},
		"bg custom filter missing opacity": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setImage"), "background_image_id": types.StringValue("x"),
			"background_image_filter_mode":  types.StringValue("custom"),
			"background_image_filter_color": types.StringValue("#000000"),
		}, 1},
		// One error per stray field, not a second round from the filter checks.
		"bg setFillColor with a custom filter": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setFillColor"), "background_color": types.StringValue("#102A43"),
			"background_image_filter_mode":  types.StringValue("custom"),
			"background_image_filter_color": types.StringValue("#000000"),
		}, 2},
		"bg setFillColor with a filter colour only": {"background_image", map[string]attr.Value{
			"mode": types.StringValue("setFillColor"), "background_color": types.StringValue("#102A43"),
			"background_image_filter_color": types.StringValue("#000000"),
		}, 1},
		"notice showNotice complete": {"custom_notice", map[string]attr.Value{
			"action": types.StringValue("showNotice"), "frequency": types.StringValue("onlyOnce"),
			"title": types.StringValue("t"), "description": types.StringValue("d"),
		}, 0},
		"notice showNotice missing all three": {"custom_notice", map[string]attr.Value{
			"action": types.StringValue("showNotice"),
		}, 3},
		"notice doNotShowNotice with title": {"custom_notice", map[string]attr.Value{
			"action": types.StringValue("doNotShowNotice"), "title": types.StringValue("t"),
		}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateListRules(t *testing.T) {
	t.Parallel()

	const trigger = "Account Protection | Failed Login"
	msg := func(e map[string]attr.Value) attr.Value {
		return listOf(t, []map[string]attr.Value{e}, "admin_messages", "messages")
	}
	certRule := func(filter map[string]attr.Value) attr.Value {
		return listOf(t, []map[string]attr.Value{{
			"url_patterns": types.ListValueMust(types.StringType,
				[]attr.Value{types.StringValue("https://e.com")}),
			"filter": sub(t, filter, "automatic_client_certificate_selection", "rules", "filter"),
		}}, "automatic_client_certificate_selection", "rules")
	}
	issuer := sub(t, map[string]attr.Value{"common_name": types.StringValue("Acme CA")},
		"automatic_client_certificate_selection", "rules", "filter", "issuer")
	engines := func(names ...string) attr.Value {
		out := make([]map[string]attr.Value, 0, len(names))
		for _, n := range names {
			out = append(out, map[string]attr.Value{"name": types.StringValue(n)})
		}
		return listOf(t, out, "search_engine_content_filtering", "engines")
	}
	override := func(elems ...map[string]attr.Value) attr.Value {
		return listOf(t, elems, "custom_texts", "overrides")
	}

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    int
	}{
		"message with both link fields": {"admin_messages", map[string]attr.Value{
			"mode": types.StringValue("enabled"),
			"messages": msg(map[string]attr.Value{
				"title": types.StringValue("t"), "description": types.StringValue("d"),
				"external_link":      types.StringValue("https://e.com"),
				"external_link_name": types.StringValue("More"),
			}),
		}, 0},
		"message with link but no name": {"admin_messages", map[string]attr.Value{
			"mode": types.StringValue("enabled"),
			"messages": msg(map[string]attr.Value{
				"title": types.StringValue("t"), "description": types.StringValue("d"),
				"external_link": types.StringValue("https://e.com"),
			}),
		}, 1},
		"message with unknown link settles nothing": {"admin_messages", map[string]attr.Value{
			"mode": types.StringValue("enabled"),
			"messages": msg(map[string]attr.Value{
				"title": types.StringValue("t"), "description": types.StringValue("d"),
				"external_link": types.StringUnknown(),
			}),
		}, 0},

		"cert filter with issuer": {"automatic_client_certificate_selection", map[string]attr.Value{
			"action": types.StringValue("enable"),
			"rules":  certRule(map[string]attr.Value{"issuer": issuer}),
		}, 0},
		"cert filter with neither": {"automatic_client_certificate_selection", map[string]attr.Value{
			"action": types.StringValue("enable"),
			"rules":  certRule(map[string]attr.Value{}),
		}, 1},

		"engines enabled": {"search_engine_content_filtering", map[string]attr.Value{
			"action": types.StringValue("enable"), "engines": engines("Google"),
		}, 0},
		"engines when disabled": {"search_engine_content_filtering", map[string]attr.Value{
			"action": types.StringValue("disable"), "engines": engines("Google"),
		}, 1},
		"no engines when enabled": {"search_engine_content_filtering", map[string]attr.Value{
			"action": types.StringValue("enable"), "engines": engines(),
		}, 1},
		"duplicate engine": {"search_engine_content_filtering", map[string]attr.Value{
			"action": types.StringValue("enable"), "engines": engines("Google", "Google"),
		}, 1},

		"override with a title": {"custom_texts", map[string]attr.Value{
			"mode": types.StringValue("customizeTexts"),
			"overrides": override(map[string]attr.Value{
				"trigger": types.StringValue(trigger), "title": types.StringValue("t"),
			}),
		}, 0},
		"override with nothing set": {"custom_texts", map[string]attr.Value{
			"mode": types.StringValue("customizeTexts"),
			"overrides": override(map[string]attr.Value{
				"trigger": types.StringValue(trigger),
			}),
		}, 1},
		"duplicate trigger": {"custom_texts", map[string]attr.Value{
			"mode": types.StringValue("customizeTexts"),
			"overrides": override(
				map[string]attr.Value{"trigger": types.StringValue(trigger), "title": types.StringValue("a")},
				map[string]attr.Value{"trigger": types.StringValue(trigger), "title": types.StringValue("b")},
			),
		}, 1},

		"preferences a JSON object": {"custom_browser_preferences", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "preferences": types.StringValue(`{"a":1}`),
		}, 0},
		"preferences not an object": {"custom_browser_preferences", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "preferences": types.StringValue("[1,2]"),
		}, 1},
		"profile preferences not an object": {"custom_profile_preferences", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "preferences": types.StringValue("nope"),
		}, 1},
		// null decodes into a Go map without error, but it is not an object.
		"preferences null": {"custom_browser_preferences", map[string]attr.Value{
			"mode": types.StringValue("enabled"), "preferences": types.StringValue("null"),
		}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateIdentityProviderSyncedShortcuts(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		set  map[string]attr.Value
		want int
	}{
		"entraID with app provider id": {map[string]attr.Value{
			"action": types.StringValue("enabled"), "idp_provider": types.StringValue("entraID"),
			"idp_apps_provider_id": types.StringValue("00000000-0000-0000-0000-000000000000"),
		}, 0},
		"entraID without app provider id": {map[string]attr.Value{
			"action": types.StringValue("enabled"), "idp_provider": types.StringValue("entraID"),
		}, 1},
		"another provider with app provider id": {map[string]attr.Value{
			"action": types.StringValue("enabled"), "idp_provider": types.StringValue("okta"),
			"idp_apps_provider_id": types.StringValue("00000000-0000-0000-0000-000000000000"),
		}, 1},
		"another provider alone": {map[string]attr.Value{
			"action": types.StringValue("enabled"), "idp_provider": types.StringValue("okta"),
		}, 0},
		"enabled without a provider": {map[string]attr.Value{
			"action": types.StringValue("enabled"),
		}, 1},
		"disabled with a provider": {map[string]attr.Value{
			"action": types.StringValue("disabled"), "idp_provider": types.StringValue("entraID"),
		}, 1},
		"disabled with both": {map[string]attr.Value{
			"action": types.StringValue("disabled"), "idp_provider": types.StringValue("entraID"),
			"idp_apps_provider_id": types.StringValue("00000000-0000-0000-0000-000000000000"),
		}, 2},
		"disabled alone": {map[string]attr.Value{
			"action": types.StringValue("disabled"),
		}, 0},
		"unknown provider settles nothing": {map[string]attr.Value{
			"action": types.StringValue("enabled"), "idp_provider": types.StringUnknown(),
			"idp_apps_provider_id": types.StringValue("00000000-0000-0000-0000-000000000000"),
		}, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := errs(t, oneControl(t, "identity_provider_synced_shortcuts", tc.set))
			if got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

// Every rule must stay quiet on an unknown control: a configuration
// interpolating one from another resource has to plan.
func TestValidateControlsAcceptsUnknownControls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ctlTypes := gen.ControlsValue{}.AttributeTypes(ctx)

	for name, ty := range ctlTypes {
		attrs := make(map[string]attr.Value, len(ctlTypes))
		for n, t2 := range ctlTypes {
			v, err := t2.ValueFromTerraform(ctx, tftypesNull(t, t2))
			if err != nil {
				t.Fatalf("null %s: %s", n, err)
			}
			attrs[n] = v
		}
		unknown, err := ty.ValueFromTerraform(ctx, tftypesUnknown(t, ty))
		if err != nil {
			t.Fatalf("unknown %s: %s", name, err)
		}
		attrs[name] = unknown
		if got := errs(t, types.ObjectValueMust(ctlTypes, attrs)); got != 0 {
			t.Errorf("%s unknown: errors = %d, want 0", name, got)
		}
	}
}

// history_collection is the one control whose rules reach outside itself, so
// it is the one validator taking scope as well as controls.
func TestValidateHistoryCollectionScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	scopeWith := func(users map[string]attr.Value, deviceGroups map[string]attr.Value) basetypes.ObjectValue {
		scopeTypes := gen.ScopeValue{}.AttributeTypes(ctx)
		attrs := map[string]attr.Value{}
		for n, ty := range scopeTypes {
			v, err := ty.ValueFromTerraform(ctx, tftypesNull(t, ty))
			if err != nil {
				t.Fatalf("null %s: %s", n, err)
			}
			attrs[n] = v
		}
		if users != nil {
			attrs["users"] = object(t, scopeTypes["users"], users)
		}
		if deviceGroups != nil {
			attrs["device_groups"] = object(t, scopeTypes["device_groups"], deviceGroups)
		}
		return types.ObjectValueMust(scopeTypes, attrs)
	}
	userSet := func(n int) attr.Value {
		out := make([]attr.Value, 0, n)
		for i := range n {
			out = append(out, types.StringValue("0UR01KT760SEQG867237CP0YZEJ"+string(rune('A'+i%26))+string(rune('A'+i/26))))
		}
		return types.SetValueMust(types.StringType, out)
	}

	cases := map[string]struct {
		action       string
		users        map[string]attr.Value
		deviceGroups map[string]attr.Value
		want         int
	}{
		"enabled with named users": {"enable", map[string]attr.Value{
			"is_any": types.BoolValue(false), "users": userSet(2),
		}, nil, 0},
		"enabled with is_any": {"enable", map[string]attr.Value{
			"is_any": types.BoolValue(true),
		}, nil, 1},
		"disabled with is_any": {"disable", map[string]attr.Value{
			"is_any": types.BoolValue(true),
		}, nil, 0},
		"enabled with user groups": {"enable", map[string]attr.Value{
			"is_any": types.BoolValue(false), "users": userSet(1),
			"user_groups": types.SetValueMust(types.StringType,
				[]attr.Value{types.StringValue("0UG01KT760SEQG867237CP0YZEJ")}),
		}, nil, 1},
		"enabled with device groups": {"enable", map[string]attr.Value{
			"is_any": types.BoolValue(false), "users": userSet(1),
		}, map[string]attr.Value{
			"is_any": types.BoolValue(false),
			"device_groups": types.SetValueMust(types.StringType,
				[]attr.Value{types.StringValue("0DG01KT760SEQG867237CP0YZEJ")}),
		}, 1},
		"enabled with 51 users": {"enable", map[string]attr.Value{
			"is_any": types.BoolValue(false), "users": userSet(51),
		}, nil, 1},
		"enabled with 50 users": {"enable", map[string]attr.Value{
			"is_any": types.BoolValue(false), "users": userSet(50),
		}, nil, 0},
		// No users block at all: there is nothing naming who it applies to.
		"enabled with no users block": {"enable", nil, nil, 1},
		"unknown action settles nothing": {"", map[string]attr.Value{
			"is_any": types.BoolValue(true),
		}, nil, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			action := tc.action
			controls := oneControl(t, "history_collection", map[string]attr.Value{
				"action": func() attr.Value {
					if action == "" {
						return types.StringUnknown()
					}
					return types.StringValue(action)
				}(),
			})
			var diags diag.Diagnostics
			validateHistoryCollectionScope(ctx, controls, scopeWith(tc.users, tc.deviceGroups), &diags)
			if got := len(diags.Errors()); got != tc.want {
				t.Errorf("errors = %d, want %d: %v", got, tc.want, diags.Errors())
			}
		})
	}
	// No scope block applies the rule everywhere; an unknown one, or an unknown
	// users block, may still resolve to named users.
	scopeTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	scopeWithUnknownUsers := func() basetypes.ObjectValue {
		attrs := scopeWith(nil, nil).Attributes()
		v, err := scopeTypes["users"].ValueFromTerraform(ctx, tftypesUnknown(t, scopeTypes["users"]))
		if err != nil {
			t.Fatalf("unknown users: %s", err)
		}
		attrs["users"] = v
		return types.ObjectValueMust(scopeTypes, attrs)
	}
	for name, tc := range map[string]struct {
		action string
		scope  basetypes.ObjectValue
		want   int
	}{
		"enabled with no scope":      {"enable", types.ObjectNull(scopeTypes), 1},
		"enabled with unknown users": {"enable", scopeWithUnknownUsers(), 0},
		"disabled with no scope":     {"disable", types.ObjectNull(scopeTypes), 0},
		"enabled with unknown scope": {"enable", types.ObjectUnknown(scopeTypes), 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			controls := oneControl(t, "history_collection", map[string]attr.Value{
				"action": types.StringValue(tc.action),
			})
			var diags diag.Diagnostics
			validateHistoryCollectionScope(ctx, controls, tc.scope, &diags)
			if got := len(diags.Errors()); got != tc.want {
				t.Errorf("errors = %d, want %d: %v", got, tc.want, diags.Errors())
			}
		})
	}
}

func TestValidateEnterpriseBrowserPolicies(t *testing.T) {
	t.Parallel()

	policies := func(values ...attr.Value) attr.Value {
		elems := make([]map[string]attr.Value, 0, len(values))
		for _, v := range values {
			elems = append(elems, map[string]attr.Value{"policy": types.StringValue("X"), "value": v})
		}
		return listOf(t, elems, "enterprise_browser_policies", "policies")
	}

	for name, tc := range map[string]struct {
		value attr.Value
		want  int
	}{
		"jsonencoded boolean":           {types.StringValue(`true`), 0},
		"jsonencoded string":            {types.StringValue(`"C:\\alt.exe"`), 0},
		"jsonencoded array":             {types.StringValue(`["a.example.com"]`), 0},
		"plain text is not JSON":        {types.StringValue(`C:\alt.exe`), 1},
		"unknown value settles nothing": {types.StringUnknown(), 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := errs(t, oneControl(t, "enterprise_browser_policies", map[string]attr.Value{
				"mode":     types.StringValue("enabled"),
				"policies": policies(tc.value),
			}))
			if got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestValidateRequiredRuleFields(t *testing.T) {
	t.Parallel()

	origins := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("https://e.com")})
	noOrigins := types.ListValueMust(types.StringType, []attr.Value{})
	patterns := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("https://e.com")})
	ips := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("10.0.0.1")})
	filter := sub(t, map[string]attr.Value{
		"issuer": sub(t, map[string]attr.Value{"common_name": types.StringValue("c")},
			"automatic_client_certificate_selection", "rules", "filter", "issuer"),
	}, "automatic_client_certificate_selection", "rules", "filter")

	for name, tc := range map[string]struct {
		control string
		set     map[string]attr.Value
		want    int
	}{
		"auto launch complete": {"auto_launch_external_applications", map[string]attr.Value{
			"action": types.StringValue("bypassPrompt"),
			"rules": listOf(t, []map[string]attr.Value{{"protocol": types.StringValue("msteams"), "allowed_origins": origins}},
				"auto_launch_external_applications", "rules"),
		}, 0},
		"auto launch without allowed_origins": {"auto_launch_external_applications", map[string]attr.Value{
			"action": types.StringValue("bypassPrompt"),
			"rules": listOf(t, []map[string]attr.Value{{"protocol": types.StringValue("msteams")}},
				"auto_launch_external_applications", "rules"),
		}, 1},
		"auto launch with empty allowed_origins": {"auto_launch_external_applications", map[string]attr.Value{
			"action": types.StringValue("bypassPrompt"),
			"rules": listOf(t, []map[string]attr.Value{{"protocol": types.StringValue("msteams"), "allowed_origins": noOrigins}},
				"auto_launch_external_applications", "rules"),
		}, 1},
		"auto launch without protocol": {"auto_launch_external_applications", map[string]attr.Value{
			"action": types.StringValue("bypassPrompt"),
			"rules": listOf(t, []map[string]attr.Value{{"allowed_origins": origins}},
				"auto_launch_external_applications", "rules"),
		}, 1},
		"auto launch with unknown allowed_origins": {"auto_launch_external_applications", map[string]attr.Value{
			"action": types.StringValue("bypassPrompt"),
			"rules": listOf(t, []map[string]attr.Value{{"protocol": types.StringValue("msteams"),
				"allowed_origins": types.ListUnknown(types.StringType)}},
				"auto_launch_external_applications", "rules"),
		}, 0},
		"cert selection complete": {"automatic_client_certificate_selection", map[string]attr.Value{
			"action": types.StringValue("enable"),
			"rules": listOf(t, []map[string]attr.Value{{"url_patterns": patterns, "filter": filter}},
				"automatic_client_certificate_selection", "rules"),
		}, 0},
		"cert selection without url_patterns": {"automatic_client_certificate_selection", map[string]attr.Value{
			"action": types.StringValue("enable"),
			"rules": listOf(t, []map[string]attr.Value{{"filter": filter}},
				"automatic_client_certificate_selection", "rules"),
		}, 1},
		"cert selection without filter": {"automatic_client_certificate_selection", map[string]attr.Value{
			"action": types.StringValue("enable"),
			"rules": listOf(t, []map[string]attr.Value{{"url_patterns": patterns}},
				"automatic_client_certificate_selection", "rules"),
		}, 1},
		"host detection complete": {"internal_network_detection", map[string]attr.Value{
			"action": types.StringValue("enabled"),
			"host_detection": sub(t, map[string]attr.Value{"fqdn": types.StringValue("e.com"), "expected_ip_addresses": ips},
				"internal_network_detection", "host_detection"),
		}, 0},
		"host detection without expected_ip_addresses": {"internal_network_detection", map[string]attr.Value{
			"action": types.StringValue("enabled"),
			"host_detection": sub(t, map[string]attr.Value{"fqdn": types.StringValue("e.com")},
				"internal_network_detection", "host_detection"),
		}, 1},
		"host detection without fqdn": {"internal_network_detection", map[string]attr.Value{
			"action": types.StringValue("enabled"),
			"host_detection": sub(t, map[string]attr.Value{"expected_ip_addresses": ips},
				"internal_network_detection", "host_detection"),
		}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

// Measured on staging: the API rejects each of these even as false in these modes
// ("must not be set"), so false must fail at plan time rather than at apply.
func TestValidateRejectsFalseWhereTheAPIDoes(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    int
	}{
		"internal_network_detection disabled with agent_detection false": {"internal_network_detection", map[string]attr.Value{
			"action": types.StringValue("disabled"), "agent_detection": types.BoolValue(false),
		}, 1},
		"internal_network_detection disabled with agent_detection true": {"internal_network_detection", map[string]attr.Value{
			"action": types.StringValue("disabled"), "agent_detection": types.BoolValue(true),
		}, 1},
		"default_search_provider userChoice with recommended false": {"default_search_provider", map[string]attr.Value{
			"action": types.StringValue("userChoice"), "recommended": types.BoolValue(false),
		}, 1},
		"default_search_provider userChoice with recommended true": {"default_search_provider", map[string]attr.Value{
			"action": types.StringValue("userChoice"), "recommended": types.BoolValue(true),
		}, 1},
		"deployment_upgrade pinned with expedite false": {"deployment_upgrade", map[string]attr.Value{
			"mode":                               types.StringValue("pinned"),
			"pinned_versions":                    unknownOf(t, "deployment_upgrade", "pinned_versions"),
			"expedite_critical_security_updates": types.BoolValue(false),
		}, 1},
		"deployment_upgrade pinned with expedite true": {"deployment_upgrade", map[string]attr.Value{
			"mode":                               types.StringValue("pinned"),
			"pinned_versions":                    unknownOf(t, "deployment_upgrade", "pinned_versions"),
			"expedite_critical_security_updates": types.BoolValue(true),
		}, 1},
		"deployment_upgrade noUpdates with expedite false": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("noUpdates"), "expedite_critical_security_updates": types.BoolValue(false),
		}, 1},
		"deployment_upgrade noUpdates with expedite true": {"deployment_upgrade", map[string]attr.Value{
			"mode": types.StringValue("noUpdates"), "expedite_critical_security_updates": types.BoolValue(true),
		}, 1},
		"zero delay with expedite false": {"deployment_upgrade", map[string]attr.Value{
			"mode":                               types.StringValue("default"),
			"version_update_delay_days":          types.Int64Value(0),
			"expedite_critical_security_updates": types.BoolValue(false),
		}, 1},
		"zero delay with expedite true": {"deployment_upgrade", map[string]attr.Value{
			"mode":                               types.StringValue("default"),
			"version_update_delay_days":          types.Int64Value(0),
			"expedite_critical_security_updates": types.BoolValue(true),
		}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := errs(t, oneControl(t, tc.control, tc.set)); got != tc.want {
				t.Errorf("errors = %d, want %d", got, tc.want)
			}
		})
	}
}

// A control whose shape does not match its generated type is reported, not
// silently skipped: here admin_messages is missing its messages attribute, which a
// string-key read would have taken as null and accepted under mode = "disabled".
func TestValidateControlsReportsAMismatchedControl(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	ctlTypes := gen.ControlsValue{}.AttributeTypes(ctx)
	attrs := oneControl(t, "sidebar", map[string]attr.Value{"action": types.StringValue("enable")}).Attributes()
	ctlTypes["admin_messages"] = basetypes.ObjectType{AttrTypes: map[string]attr.Type{"mode": types.StringType}}
	attrs["admin_messages"] = types.ObjectValueMust(
		map[string]attr.Type{"mode": types.StringType},
		map[string]attr.Value{"mode": types.StringValue("disabled")},
	)

	var diags diag.Diagnostics
	validateControls(ctx, types.ObjectValueMust(ctlTypes, attrs), &diags)
	if !diags.HasError() {
		t.Fatal("expected an error for a control that does not match its generated type, got none")
	}
}

// Each control is its own code now, so each check gets a violating case and a
// passing case of its own; one control's tests no longer cover another's copy.

func TestValidateModeGatedControls(t *testing.T) {
	t.Parallel()

	message := listOf(t, []map[string]attr.Value{{
		"title": types.StringValue("t"), "description": types.StringValue("d"),
	}}, "admin_messages", "messages")
	sidebarShortcuts := listOf(t, []map[string]attr.Value{{}}, "sidebar", "shortcuts")
	managedShortcuts := listOf(t, []map[string]attr.Value{{}}, "managed_shortcuts", "shortcuts")

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    []string
	}{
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
		"company_logo dark_mode_logo uploadDarkLogo without id": {"company_logo", map[string]attr.Value{
			"mode": types.StringValue("setCompanyLogo"), "company_logo_id": types.StringValue("x"),
			"dark_mode_logo": sub(t, map[string]attr.Value{
				"mode": types.StringValue("uploadDarkLogo"),
			}, "company_logo", "dark_mode_logo"),
		}, []string{"Missing dark_mode_logo.company_logo_id"}},
		"company_logo dark_mode_logo uploadDarkLogo with id": {"company_logo", map[string]attr.Value{
			"mode": types.StringValue("setCompanyLogo"), "company_logo_id": types.StringValue("x"),
			"dark_mode_logo": sub(t, map[string]attr.Value{
				"mode": types.StringValue("uploadDarkLogo"), "company_logo_id": types.StringValue("d"),
			}, "company_logo", "dark_mode_logo"),
		}, nil},
		"company_logo dark_mode_logo invertDefaultLogo with id": {"company_logo", map[string]attr.Value{
			"mode": types.StringValue("setCompanyLogo"), "company_logo_id": types.StringValue("x"),
			"dark_mode_logo": sub(t, map[string]attr.Value{
				"mode": types.StringValue("invertDefaultLogo"), "company_logo_id": types.StringValue("d"),
			}, "company_logo", "dark_mode_logo"),
		}, []string{"Unused dark_mode_logo.company_logo_id"}},
		"company_logo dark_mode_logo useDefaultLogo with id": {"company_logo", map[string]attr.Value{
			"mode": types.StringValue("setCompanyLogo"), "company_logo_id": types.StringValue("x"),
			"dark_mode_logo": sub(t, map[string]attr.Value{
				"mode": types.StringValue("useDefaultLogo"), "company_logo_id": types.StringValue("d"),
			}, "company_logo", "dark_mode_logo"),
		}, []string{"Unused dark_mode_logo.company_logo_id"}},
		"company_logo dark_mode_logo useDefaultLogo alone": {"company_logo", map[string]attr.Value{
			"mode": types.StringValue("setCompanyLogo"), "company_logo_id": types.StringValue("x"),
			"dark_mode_logo": sub(t, map[string]attr.Value{
				"mode": types.StringValue("useDefaultLogo"),
			}, "company_logo", "dark_mode_logo"),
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
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateControls(context.Background(), oneControl(t, tc.control, tc.set), &diags)
			got := []string{}
			for _, e := range diags.Errors() {
				got = append(got, e.Summary())
			}
			slices.Sort(got)
			want := append([]string{}, tc.want...)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("errors = %q, want %q", got, want)
			}
		})
	}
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

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    []string
	}{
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
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateControls(context.Background(), oneControl(t, tc.control, tc.set), &diags)
			got := []string{}
			for _, e := range diags.Errors() {
				got = append(got, e.Summary())
			}
			slices.Sort(got)
			want := append([]string{}, tc.want...)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("errors = %q, want %q", got, want)
			}
		})
	}
}

func TestValidateBackgroundImagePerMode(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    []string
	}{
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
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateControls(context.Background(), oneControl(t, tc.control, tc.set), &diags)
			got := []string{}
			for _, e := range diags.Errors() {
				got = append(got, e.Summary())
			}
			slices.Sort(got)
			want := append([]string{}, tc.want...)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("errors = %q, want %q", got, want)
			}
		})
	}
}

func TestValidateNoticeAndSearchProviderUnusedSettings(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    []string
	}{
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
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateControls(context.Background(), oneControl(t, tc.control, tc.set), &diags)
			got := []string{}
			for _, e := range diags.Errors() {
				got = append(got, e.Summary())
			}
			slices.Sort(got)
			want := append([]string{}, tc.want...)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("errors = %q, want %q", got, want)
			}
		})
	}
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

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    []string
	}{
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
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateControls(context.Background(), oneControl(t, tc.control, tc.set), &diags)
			got := []string{}
			for _, e := range diags.Errors() {
				got = append(got, e.Summary())
			}
			slices.Sort(got)
			want := append([]string{}, tc.want...)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("errors = %q, want %q", got, want)
			}
		})
	}
}

// Each of the eight steps is written out separately, so each is tested separately.
func TestValidateOnboardingWizardEachStep(t *testing.T) {
	t.Parallel()

	// Every step present with enabled set, welcome on, so a passing case shows something.
	welcomeOn := sub(t, map[string]attr.Value{"enabled": types.BoolValue(true)}, "onboarding_wizard", "steps", "welcome")
	welcomeWithoutEnabled := sub(t, map[string]attr.Value{}, "onboarding_wizard", "steps", "welcome")
	customizeOff := sub(t, map[string]attr.Value{"enabled": types.BoolValue(false)}, "onboarding_wizard", "steps", "customize")
	customizeWithoutEnabled := sub(t, map[string]attr.Value{}, "onboarding_wizard", "steps", "customize")
	importStepOn := sub(t, map[string]attr.Value{"enabled": types.BoolValue(true)}, "onboarding_wizard", "steps", "import")
	importStepOff := sub(t, map[string]attr.Value{"enabled": types.BoolValue(false)}, "onboarding_wizard", "steps", "import")
	importStepWithoutEnabled := sub(t, map[string]attr.Value{}, "onboarding_wizard", "steps", "import")
	policyOn := sub(t, map[string]attr.Value{"enabled": types.BoolValue(true)}, "onboarding_wizard", "steps", "policy")
	policyOff := sub(t, map[string]attr.Value{"enabled": types.BoolValue(false)}, "onboarding_wizard", "steps", "policy")
	policyWithoutEnabled := sub(t, map[string]attr.Value{}, "onboarding_wizard", "steps", "policy")
	extensionOn := sub(t, map[string]attr.Value{"enabled": types.BoolValue(true)}, "onboarding_wizard", "steps", "extension")
	extensionOff := sub(t, map[string]attr.Value{"enabled": types.BoolValue(false)}, "onboarding_wizard", "steps", "extension")
	extensionWithoutEnabled := sub(t, map[string]attr.Value{}, "onboarding_wizard", "steps", "extension")
	restrictionOn := sub(t, map[string]attr.Value{"enabled": types.BoolValue(true)}, "onboarding_wizard", "steps", "restriction")
	restrictionOff := sub(t, map[string]attr.Value{"enabled": types.BoolValue(false)}, "onboarding_wizard", "steps", "restriction")
	restrictionWithoutEnabled := sub(t, map[string]attr.Value{}, "onboarding_wizard", "steps", "restriction")
	mobileOn := sub(t, map[string]attr.Value{"enabled": types.BoolValue(true)}, "onboarding_wizard", "steps", "mobile")
	mobileOff := sub(t, map[string]attr.Value{"enabled": types.BoolValue(false)}, "onboarding_wizard", "steps", "mobile")
	mobileWithoutEnabled := sub(t, map[string]attr.Value{}, "onboarding_wizard", "steps", "mobile")
	passwordManagerOn := sub(t, map[string]attr.Value{"enabled": types.BoolValue(true)}, "onboarding_wizard", "steps", "password_manager")
	passwordManagerOff := sub(t, map[string]attr.Value{"enabled": types.BoolValue(false)}, "onboarding_wizard", "steps", "password_manager")
	passwordManagerWithoutEnabled := sub(t, map[string]attr.Value{}, "onboarding_wizard", "steps", "password_manager")
	welcomeWithLinkWithoutLabel := sub(t, map[string]attr.Value{
		"enabled": types.BoolValue(true),
		"link":    sub(t, map[string]attr.Value{"url": types.StringValue("https://e.com")}, "onboarding_wizard", "steps", "welcome", "link"),
	}, "onboarding_wizard", "steps", "welcome")
	welcomeWithCompleteLink := sub(t, map[string]attr.Value{
		"enabled": types.BoolValue(true),
		"link":    sub(t, map[string]attr.Value{"label": types.StringValue("Docs"), "url": types.StringValue("https://e.com")}, "onboarding_wizard", "steps", "welcome", "link"),
	}, "onboarding_wizard", "steps", "welcome")

	cases := map[string]struct {
		control string
		set     map[string]attr.Value
		want    []string
	}{
		"welcome missing": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step"}},
		"welcome without enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeWithoutEnabled,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step setting"}},
		"welcome with enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, nil},
		"customize missing": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step"}},
		"customize without enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeWithoutEnabled,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step setting"}},
		"customize with enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, nil},
		"import missing": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step"}},
		"import without enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepWithoutEnabled,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step setting"}},
		"import with enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOn,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, nil},
		"policy missing": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step"}},
		"policy without enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyWithoutEnabled,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step setting"}},
		"policy with enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOn,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, nil},
		"extension missing": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step"}},
		"extension without enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionWithoutEnabled,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step setting"}},
		"extension with enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOn,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, nil},
		"restriction missing": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step"}},
		"restriction without enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionWithoutEnabled,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step setting"}},
		"restriction with enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOn,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, nil},
		"mobile missing": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step"}},
		"mobile without enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileWithoutEnabled,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step setting"}},
		"mobile with enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOn,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, nil},
		"password_manager missing": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":     welcomeOn,
				"customize":   customizeOff,
				"import":      importStepOff,
				"policy":      policyOff,
				"extension":   extensionOff,
				"restriction": restrictionOff,
				"mobile":      mobileOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step"}},
		"password_manager without enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerWithoutEnabled,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing step setting"}},
		"password_manager with enabled": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeOn,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOn,
			}, "onboarding_wizard", "steps"),
		}, nil},
		"welcome link without label": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeWithLinkWithoutLabel,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, []string{"Missing link setting"}},
		"welcome link complete": {"onboarding_wizard", map[string]attr.Value{
			"enabled": types.BoolValue(true),
			"steps": sub(t, map[string]attr.Value{
				"welcome":          welcomeWithCompleteLink,
				"customize":        customizeOff,
				"import":           importStepOff,
				"policy":           policyOff,
				"extension":        extensionOff,
				"restriction":      restrictionOff,
				"mobile":           mobileOff,
				"password_manager": passwordManagerOff,
			}, "onboarding_wizard", "steps"),
		}, nil},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateControls(context.Background(), oneControl(t, tc.control, tc.set), &diags)
			got := []string{}
			for _, e := range diags.Errors() {
				got = append(got, e.Summary())
			}
			slices.Sort(got)
			want := append([]string{}, tc.want...)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("errors = %q, want %q", got, want)
			}
		})
	}
}
