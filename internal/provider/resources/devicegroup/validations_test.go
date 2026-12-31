// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_device_group"
)

func validated(t *testing.T, platform, attributesJSON string) diag.Diagnostics {
	t.Helper()
	m := group("", "laptops", plannedAttributes(t, attributesJSON))
	m.Platform = types.StringValue(platform)
	return validatedModel(m)
}

func validatedModel(m gen.DeviceGroupModel) diag.Diagnostics {
	var diags diag.Diagnostics
	validate(context.Background(), m, &diags)
	return diags
}

func assertRejected(t *testing.T, diags diag.Diagnostics, wantPath string, wantText ...string) {
	t.Helper()
	if diags.ErrorsCount() != 1 {
		t.Fatalf("errors = %d (%s), want exactly one", diags.ErrorsCount(), errorText(diags))
	}
	e := diags.Errors()[0]
	withPath, ok := e.(diag.DiagnosticWithPath)
	if !ok || withPath.Path().String() != wantPath {
		t.Errorf("error path = %v, want %s", e, wantPath)
	}
	for _, s := range wantText {
		if !strings.Contains(e.Summary()+" "+e.Detail(), s) {
			t.Errorf("error %q, want it to mention %q", e.Summary()+": "+e.Detail(), s)
		}
	}
}

func as[T any](t *testing.T, v any) T {
	t.Helper()
	out, ok := v.(T)
	if !ok {
		t.Fatalf("value is %T, want %T", v, out)
	}
	return out
}

func assertAccepted(t *testing.T, diags diag.Diagnostics) {
	t.Helper()
	if diags.HasError() {
		t.Errorf("errors = %s, want none", errorText(diags))
	}
}

func regKeys(paths ...string) string {
	keys := make([]string, len(paths))
	for i, p := range paths {
		keys[i] = fmt.Sprintf(`{"path":%q}`, p)
	}
	return `{"registry":{"enabled":true,"regKeys":[` + strings.Join(keys, ",") + `]}}`
}

func numberedKeys(n int) []string {
	keys := make([]string, n)
	for i := range keys {
		keys[i] = fmt.Sprintf(`HKEY_USERS\k%d`, i)
	}
	return keys
}

func TestValidate_wrongPlatformCheckIsRejected(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		platform, check, json, supported string
	}{
		{"Mobile Browser", "screen_lock", `{"screenLock":{"enabled":true}}`, "Desktop Browser"},
		{"Desktop Browser", "mobile_screen_lock", `{"mobileScreenLock":{"enabled":true}}`, "Mobile Browser"},
		{"Browser Extension", "firewall", `{"firewall":{"enabled":true}}`, "Desktop Browser"},
		{"Chromebook", "os_version", `{"osVersion":{"enabled":true}}`, "Browser Extension, Desktop Browser"},
		{"Mobile Browser", "browser_brand", `{"browserBrand":{"enabled":false}}`, "Browser Extension, Desktop Browser"},
	} {
		t.Run(tc.platform+"/"+tc.check, func(t *testing.T) {
			t.Parallel()
			assertRejected(t, validated(t, tc.platform, tc.json), "attributes."+tc.check, tc.platform, tc.supported)
		})
	}
}

func TestValidate_checksOnTheirPlatformPass(t *testing.T) {
	t.Parallel()
	for platform, checks := range platformChecks {
		for _, check := range checks {
			m := group("", "laptops", configuredCheck(t, check))
			m.Platform = types.StringValue(platform)
			if diags := validatedModel(m); diags.HasError() {
				t.Errorf("%s on %s: %s", check, platform, errorText(diags))
			}
		}
	}
}

// configuredCheck sets one check to {enabled = false}, which every check accepts, via its JSON name.
func configuredCheck(t *testing.T, check string) gen.AttributesValue {
	t.Helper()
	field, ok := reflect.TypeOf(Attributes{}).FieldByNameFunc(func(n string) bool {
		f, _ := reflect.TypeOf(Attributes{}).FieldByName(n)
		return f.Tag.Get("tfsdk") == check
	})
	if !ok {
		t.Fatalf("no Attributes field tagged %s", check)
	}
	jsonName := strings.Split(field.Tag.Get("json"), ",")[0]
	return plannedAttributes(t, `{"`+jsonName+`":{"enabled":false}}`)
}

func TestValidate_unknownPlatformSkipsThePlatformRule(t *testing.T) {
	t.Parallel()
	m := group("", "laptops", plannedAttributes(t, `{"mobileScreenLock":{"enabled":true}}`))
	m.Platform = types.StringUnknown()
	assertAccepted(t, validatedModel(m))
}

func TestValidate_unknownCheckOnTheWrongPlatformPasses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	obj, _ := plannedAttributes(t, `{}`).ToObjectValue(ctx)
	checks := obj.Attributes()
	checks["screen_lock"] = types.ObjectUnknown(as[types.Object](t, checks["screen_lock"]).AttributeTypes(ctx))
	attributes, d := gen.NewAttributesValue(obj.AttributeTypes(ctx), checks)
	if d.HasError() {
		t.Fatalf("attributes: %v", d)
	}
	m := group("", "phones", attributes)
	m.Platform = types.StringValue("Mobile Browser")
	assertAccepted(t, validatedModel(m))
}

func TestValidate_nullOrUnknownAttributesPass(t *testing.T) {
	t.Parallel()
	for _, attributes := range []gen.AttributesValue{gen.NewAttributesValueNull(), gen.NewAttributesValueUnknown()} {
		m := group("", "laptops", attributes)
		m.Platform = types.StringValue("Chromebook")
		assertAccepted(t, validatedModel(m))
	}
}

func TestValidate_registry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, json, path string
		want             []string
	}{
		{"no keys", `{"registry":{"enabled":true}}`, "attributes.registry.reg_keys", []string{"at least one"}},
		{"empty key list", `{"registry":{"enabled":true,"regKeys":[]}}`, "attributes.registry.reg_keys", []string{"at least one"}},
		{"eleven keys", regKeys(numberedKeys(11)...), "attributes.registry.reg_keys", []string{"at most 10", "11"}},
		{"empty path", regKeys(`HKEY_USERS\a`, ""), "attributes.registry.reg_keys[1].path", []string{"empty"}},
		{"short hive name", regKeys(`HKLM\SOFTWARE`), "attributes.registry.reg_keys[0].path", []string{"HKEY_LOCAL_MACHINE\\", `HKLM\SOFTWARE`}},
		{"hive without backslash", regKeys(`HKEY_USERS`), "attributes.registry.reg_keys[0].path", []string{"HKEY_USERS\\"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertRejected(t, validated(t, "Desktop Browser", tc.json), tc.path, tc.want...)
		})
	}

	for _, tc := range []struct{ name, json string }{
		{"exactly ten keys", regKeys(numberedKeys(10)...)},
		{"lowercase hive", regKeys(`hkey_users\x`)},
		{"bare hive with backslash", regKeys(`HKEY_CURRENT_CONFIG\`)},
		{"every hive", regKeys(`HKEY_LOCAL_MACHINE\a`, `HKEY_CURRENT_USER\a`, `HKEY_CLASSES_ROOT\a`, `HKEY_USERS\a`, `HKEY_CURRENT_CONFIG\a`)},
		{"disabled with no keys", `{"registry":{"enabled":false}}`},
		{"disabled with eleven bad keys", strings.Replace(regKeys(append(numberedKeys(10), `HKLM\x`)...), `"enabled":true`, `"enabled":false`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertAccepted(t, validated(t, "Desktop Browser", tc.json))
		})
	}
}

func TestValidate_registryUnknownsPass(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := plannedAttributes(t, regKeys(`HKLM\x`))

	unknownEnabled := withCheckField(t, base, "registry", "enabled", types.BoolUnknown())
	regKeysType := as[types.ListType](t, gen.RegistryValue{}.AttributeTypes(ctx)["reg_keys"])
	unknownKeys := withCheckField(t, plannedAttributes(t, `{"registry":{"enabled":true}}`), "registry", "reg_keys", types.ListUnknown(regKeysType.ElemType))

	for name, attributes := range map[string]gen.AttributesValue{"enabled unknown": unknownEnabled, "reg_keys unknown": unknownKeys} {
		m := group("", "laptops", attributes)
		if diags := validatedModel(m); diags.HasError() {
			t.Errorf("%s: %s", name, errorText(diags))
		}
	}
}

func mobileOs(enabled bool, ios string) string {
	return fmt.Sprintf(`{"mobileOsVersion":{"enabled":%t,"ios":{"any":false,"os":%s},"android":{"any":true,"os":[]}}}`, enabled, ios)
}

func TestValidate_mobileOsVersionNeedsExactlyOneLatest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, json string
		want       []string
	}{
		{"no latest", mobileOs(true, `[{"enabled":true,"version":"17"}]`), []string{"exactly one", "found 0"}},
		{"two latest", mobileOs(true, `[{"enabled":true,"version":"17","latest":true},{"enabled":true,"version":"16","latest":true}]`), []string{"found 2"}},
		{"two latest on a disabled check", mobileOs(false, `[{"enabled":true,"version":"17","latest":true},{"enabled":true,"version":"16","latest":true}]`), []string{"found 2", "disabled"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertRejected(t, validated(t, "Mobile Browser", tc.json), "attributes.mobile_os_version.ios.os", tc.want...)
		})
	}

	android := `{"mobileOsVersion":{"enabled":true,"ios":{"any":true,"os":[]},"android":{"any":false,"os":[{"enabled":true,"version":"14","latest":false}]}}}`
	assertRejected(t, validated(t, "Mobile Browser", android), "attributes.mobile_os_version.android.os", "android")

	for _, tc := range []struct{ name, json string }{
		{"one latest", mobileOs(true, `[{"enabled":true,"version":"17","latest":true},{"enabled":true,"version":"16"}]`)},
		{"latest on a disabled entry", mobileOs(true, `[{"enabled":false,"version":"17","latest":true},{"enabled":true,"version":"16"}]`)},
		{"empty list", mobileOs(true, `[]`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertAccepted(t, validated(t, "Mobile Browser", tc.json))
		})
	}
}

func TestValidate_mobileOsVersionUnknownLatestPasses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := plannedAttributes(t, mobileOs(true, `[{"enabled":true,"version":"17"}]`))
	obj, _ := base.ToObjectValue(ctx)
	ios := as[types.Object](t, as[types.Object](t, obj.Attributes()["mobile_os_version"]).Attributes()["ios"])
	osList := as[types.List](t, ios.Attributes()["os"])

	entry, d := as[basetypes.ObjectValuable](t, osList.Elements()[0]).ToObjectValue(ctx)
	if d.HasError() {
		t.Fatalf("entry: %v", d)
	}
	fields := entry.Attributes()
	fields["latest"] = types.BoolUnknown()
	elemType := as[basetypes.ObjectTypable](t, osList.ElementType(ctx))
	unknownLatest, d := elemType.ValueFromObject(ctx, types.ObjectValueMust(entry.AttributeTypes(ctx), fields))
	if d.HasError() {
		t.Fatalf("entry: %v", d)
	}
	iosFields := ios.Attributes()
	iosFields["os"] = types.ListValueMust(elemType, []attr.Value{unknownLatest})
	attributes := withCheckField(t, base, "mobile_os_version", "ios", types.ObjectValueMust(ios.AttributeTypes(ctx), iosFields))

	m := group("", "phones", attributes)
	m.Platform = types.StringValue("Mobile Browser")
	assertAccepted(t, validatedModel(m))
}

func TestValidate_csZtaScoreTakesOneScore(t *testing.T) {
	t.Parallel()
	assertRejected(t,
		validated(t, "Desktop Browser", `{"csZtaScore":{"enabled":true,"basicScore":"Low","overallScore":{"min":10,"max":90}}}`),
		"attributes.cs_zta_score", "basic_score", "overall_score", "keeps basic_score")
	assertRejected(t,
		validated(t, "Desktop Browser", `{"csZtaScore":{"enabled":true,"overallScore":{"min":10,"max":90},"breakdownScores":{"osScore":{"min":1,"max":2},"sensorScore":{"min":1,"max":2}}}}`),
		"attributes.cs_zta_score", "keeps overall_score")
	assertAccepted(t, validated(t, "Desktop Browser", `{"csZtaScore":{"enabled":true,"overallScore":{"min":10,"max":90}}}`))
}

func TestValidate_deviceManufacturerListsEachManufacturerOnce(t *testing.T) {
	t.Parallel()
	assertRejected(t,
		validated(t, "Desktop Browser", `{"deviceManufacturer":{"enabled":true,"selectedVendors":[{"manufacturer":"Dell","models":["XPS"]},{"manufacturer":"HP"},{"manufacturer":"Dell"}]}}`),
		"attributes.device_manufacturer.selected_vendors[2].manufacturer", `"Dell"`, "models")
	assertAccepted(t, validated(t, "Mobile Browser", `{"deviceManufacturer":{"enabled":true,"selectedVendors":[{"manufacturer":"Dell"},{"manufacturer":"HP"}]}}`))
}

func TestValidate_everyRuleReportsAtOnce(t *testing.T) {
	t.Parallel()
	diags := validated(t, "Desktop Browser", `{"registry":{"enabled":true},"csZtaScore":{"enabled":true,"basicScore":"Low","overallScore":{"min":1,"max":2}},"mobileScreenLock":{"enabled":true}}`)
	var paths []string
	for _, e := range diags.Errors() {
		paths = append(paths, as[diag.DiagnosticWithPath](t, e).Path().String())
	}
	sort.Strings(paths)
	want := "attributes.cs_zta_score attributes.mobile_screen_lock attributes.registry.reg_keys"
	if strings.Join(paths, " ") != want {
		t.Errorf("error paths = %v, want %s", paths, want)
	}
}

func TestPlatformChecks_coverEveryCheck(t *testing.T) {
	t.Parallel()
	covered := map[string]bool{}
	for _, checks := range platformChecks {
		for _, c := range checks {
			covered[c] = true
		}
	}
	for name := range (gen.AttributesValue{}).AttributeTypes(context.Background()) {
		if !covered[name] {
			t.Errorf("%s is in the schema but on no platform", name)
		}
	}
}

func TestValidateConfig_readsTheConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := group("", "phones", plannedAttributes(t, `{"screenLock":{"enabled":true}}`))
	m.Platform = types.StringValue("Mobile Browser")
	p := planOf(t, m)

	resp := resource.ValidateConfigResponse{}
	(&Resource{}).ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config(p)}, &resp)

	assertRejected(t, resp.Diagnostics, "attributes.screen_lock", "Mobile Browser")
}
