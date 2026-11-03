// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_device_group"
)

func decodeAttributes(t *testing.T, js string) *Attributes {
	t.Helper()
	var a Attributes
	if err := json.Unmarshal([]byte(js), &a); err != nil {
		t.Fatalf("decoding attributes: %v", err)
	}
	return &a
}

// plannedAttributes builds an attributes value the way Terraform would hold it, without calling the code under test.
func plannedAttributes(t *testing.T, js string) gen.AttributesValue {
	t.Helper()
	ctx := context.Background()
	attrTypes := gen.AttributesValue{}.AttributeTypes(ctx)
	obj, d := types.ObjectValueFrom(ctx, attrTypes, decodeAttributes(t, js))
	if d.HasError() {
		t.Fatalf("reflecting attributes: %v", d)
	}
	v, d := gen.NewAttributesValue(attrTypes, obj.Attributes())
	if d.HasError() {
		t.Fatalf("building attributes value: %v", d)
	}
	return v
}

func recordedAttributesJSON(t *testing.T, recorded string) string {
	t.Helper()
	var raw struct {
		Attributes json.RawMessage `json:"attributes"`
	}
	if err := json.Unmarshal([]byte(recorded), &raw); err != nil {
		t.Fatalf("decoding raw: %v", err)
	}
	return string(raw.Attributes)
}

func stateFrom(t *testing.T, api Response, current gen.DeviceGroupModel) gen.DeviceGroupModel {
	t.Helper()
	var diags diag.Diagnostics
	got := StateFromAPI(context.Background(), api, current, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	return got
}

// attrAt walks a dotted path of object attributes, taking element 0 at each list.
func attrAt(t *testing.T, v gen.AttributesValue, dotted string) attr.Value {
	t.Helper()
	obj, d := v.ToObjectValue(context.Background())
	if d.HasError() {
		t.Fatalf("attributes to object: %v", d)
	}
	var cur attr.Value = obj
	for _, name := range strings.Split(dotted, ".") {
		if l, ok := cur.(types.List); ok {
			cur = l.Elements()[0]
		}
		ov, ok := cur.(basetypes.ObjectValuable)
		if !ok {
			t.Fatalf("%s: reached %T, not an object, before %q", dotted, cur, name)
		}
		o, d := ov.ToObjectValue(context.Background())
		if d.HasError() || o.IsNull() {
			t.Fatalf("%s: reached a null object before %q", dotted, name)
		}
		cur = o.Attributes()[name]
	}
	return cur
}

func assertAttributesEqual(t *testing.T, got, want gen.AttributesValue) {
	t.Helper()
	if !got.Equal(want) {
		t.Errorf("attributes mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestStateFromAPI_minimalGroup(t *testing.T) {
	t.Parallel()

	got := stateFrom(t, decodeRecorded(t, recordedMinimalResponse), gen.DeviceGroupModel{})

	for field, pair := range map[string][2]string{
		"id":       {got.Id.ValueString(), "0DG01M4ZTPBKK8RH35473ARM057EZ"},
		"name":     {got.Name.ValueString(), "tw54735-probe-7443c3b1-capture"},
		"platform": {got.Platform.ValueString(), "Desktop Browser"},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %q, want %q", field, pair[0], pair[1])
		}
	}
	if !got.Attributes.IsNull() {
		t.Errorf("attributes = %s, want null: GET always returns {} and nothing was configured", got.Attributes)
	}
}

func TestStateFromAPI_emptyAttributesConfigured(t *testing.T) {
	t.Parallel()

	current := gen.DeviceGroupModel{Attributes: plannedAttributes(t, `{}`)}
	got := stateFrom(t, decodeRecorded(t, recordedMinimalResponse), current)

	assertAttributesEqual(t, got.Attributes, plannedAttributes(t, `{}`))
}

func TestStateFromAPI_apiOwnsTopLevelFields(t *testing.T) {
	t.Parallel()

	current := gen.DeviceGroupModel{
		Id:       types.StringValue("stale"),
		Name:     types.StringValue("renamed elsewhere"),
		Platform: types.StringValue("Mobile Browser"),
	}
	got := stateFrom(t, decodeRecorded(t, recordedMinimalResponse), current)

	if got.Id.ValueString() != "0DG01M4ZTPBKK8RH35473ARM057EZ" || got.Name.ValueString() != "tw54735-probe-7443c3b1-capture" || got.Platform.ValueString() != "Desktop Browser" {
		t.Errorf("id, name, platform = %s, %s, %s, want the API's values", got.Id, got.Name, got.Platform)
	}
}

func TestStateFromAPI_importsEveryRecordedCheck(t *testing.T) {
	t.Parallel()

	for name, recorded := range map[string]string{
		"desktop":       recordedDesktopResponse,
		"desktop extra": recordedDesktopExtraResponse,
		"desktop basic": recordedDesktopBasicResponse,
		"mobile":        recordedMobileResponse,
		"mobile extra":  recordedMobileExtraResponse,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := stateFrom(t, decodeRecorded(t, recorded), gen.DeviceGroupModel{})

			assertAttributesEqual(t, got.Attributes, plannedAttributes(t, recordedAttributesJSON(t, recorded)))
		})
	}
}

func TestStateFromAPI_valuesFromTheRecordedDesktopGroup(t *testing.T) {
	t.Parallel()

	got := stateFrom(t, decodeRecorded(t, recordedDesktopResponse), gen.DeviceGroupModel{}).Attributes

	// nil means the attribute must be null.
	for path, want := range map[string]attr.Value{
		"screen_lock.enabled":                          types.BoolValue(true),
		"screen_lock.negate":                           types.BoolValue(false),
		"privileged_process.negate":                    types.BoolValue(true),
		"os_version.windows.versions.major":            types.StringValue("10"),
		"os_version.windows.versions.editions":         nil,
		"os_version.mac_os.any":                        types.BoolValue(true),
		"registry.reg_keys.values":                     nil,
		"device_manufacturer.selected_vendors.models":  nil,
		"client_certificate.issuer_certificates.dn.cn": types.StringValue("Probe CA"),
		"client_certificate.issuer_certificates.dn.o":  nil,
		"os_password.max_age":                          types.Int64Value(90),
		"cs_zta_score.basic_score":                     nil,
		"cs_zta_score.overall_score.max":               types.Int64Value(90),
		"disk_encryption.specific_vendors":             nil,
	} {
		v := attrAt(t, got, path)
		if want == nil && !v.IsNull() {
			t.Errorf("%s = %s, want null", path, v)
		}
		if want != nil && !v.Equal(want) {
			t.Errorf("%s = %s, want %s", path, v, want)
		}
	}
}

// GET omits a check stored with enabled = false, so the configured block is written back or the apply is inconsistent.
func TestStateFromAPI_disabledCheckKeptFromConfig(t *testing.T) {
	t.Parallel()

	const configured = `{
		"screenLock": {"enabled": false, "negate": false},
		"registry": {"enabled": false, "negate": false, "regKeys": [{"path": "HKEY_CURRENT_USER\\Software\\Probe"}]},
		"firewall": {"enabled": true, "negate": false, "anyVendor": true}
	}`
	api := Response{Id: "g1", Attributes: decodeAttributes(t, `{"firewall": {"negate": false, "enabled": true, "anyVendor": true}}`)}

	got := stateFrom(t, api, gen.DeviceGroupModel{Attributes: plannedAttributes(t, configured)})

	assertAttributesEqual(t, got.Attributes, plannedAttributes(t, configured))
}

// A field inside a check is Optional+Computed, so one left out of a disabled check plans unknown; state must not keep it unknown.
func TestStateFromAPI_disabledCheckUnknownFieldsBecomeNull(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	configured := plannedAttributes(t, `{"registry": {"enabled": false, "negate": false}}`)
	obj, _ := configured.ToObjectValue(ctx)
	checks := obj.Attributes()
	registry := as[basetypes.ObjectValue](t, checks["registry"])
	fields := registry.Attributes()
	fields["reg_keys"] = types.ListUnknown(as[types.ListType](t, registry.AttributeTypes(ctx)["reg_keys"]).ElemType)
	checks["registry"] = types.ObjectValueMust(registry.AttributeTypes(ctx), fields)
	planned, d := gen.NewAttributesValue(obj.AttributeTypes(ctx), checks)
	if d.HasError() {
		t.Fatalf("building planned attributes: %v", d)
	}

	got := stateFrom(t, Response{Id: "g1", Attributes: &Attributes{}}, gen.DeviceGroupModel{Attributes: planned})

	assertAttributesEqual(t, got.Attributes, plannedAttributes(t, `{"registry": {"enabled": false, "negate": false}}`))
}

// Only a check configured as disabled is restored: an enabled one missing from GET is drift and must show.
func TestStateFromAPI_enabledCheckMissingFromAPIIsDrift(t *testing.T) {
	t.Parallel()

	current := gen.DeviceGroupModel{Attributes: plannedAttributes(t, `{"screenLock": {"enabled": true, "negate": false}}`)}
	got := stateFrom(t, Response{Id: "g1", Attributes: &Attributes{}}, current)

	assertAttributesEqual(t, got.Attributes, plannedAttributes(t, `{}`))
}

func TestStateFromAPI_checkEnabledElsewhereOverridesDisabledConfig(t *testing.T) {
	t.Parallel()

	current := gen.DeviceGroupModel{Attributes: plannedAttributes(t, `{"screenLock": {"enabled": false, "negate": false}}`)}
	api := Response{Id: "g1", Attributes: decodeAttributes(t, `{"screenLock": {"negate": true, "enabled": true}}`)}

	got := stateFrom(t, api, current)

	assertAttributesEqual(t, got.Attributes, plannedAttributes(t, `{"screenLock": {"enabled": true, "negate": true}}`))
}

func TestStateFromAPI_checksEnabledElsewhereShowWhenNothingConfigured(t *testing.T) {
	t.Parallel()

	api := Response{Id: "g1", Attributes: decodeAttributes(t, `{"screenLock": {"negate": false, "enabled": true}}`)}
	got := stateFrom(t, api, gen.DeviceGroupModel{Attributes: gen.NewAttributesValueNull()})

	assertAttributesEqual(t, got.Attributes, plannedAttributes(t, `{"screenLock": {"enabled": true, "negate": false}}`))
}

func TestStateFromAPI_missingAttributesKeyReadsAsNull(t *testing.T) {
	t.Parallel()

	got := stateFrom(t, Response{Id: "g1"}, gen.DeviceGroupModel{Attributes: gen.NewAttributesValueNull()})

	if !got.Attributes.IsNull() {
		t.Errorf("attributes = %s, want null", got.Attributes)
	}
}

func TestIsDisabled(t *testing.T) {
	t.Parallel()

	toggle := map[string]attr.Type{"enabled": types.BoolType, "negate": types.BoolType}
	withEnabled := func(enabled types.Bool) attr.Value {
		return types.ObjectValueMust(toggle, map[string]attr.Value{"enabled": enabled, "negate": types.BoolValue(false)})
	}

	for name, tc := range map[string]struct {
		check attr.Value
		want  bool
	}{
		"enabled false":   {withEnabled(types.BoolValue(false)), true},
		"enabled true":    {withEnabled(types.BoolValue(true)), false},
		"enabled unknown": {withEnabled(types.BoolUnknown()), false},
		"enabled null":    {withEnabled(types.BoolNull()), false},
		"null check":      {types.ObjectNull(toggle), false},
		"unknown check":   {types.ObjectUnknown(toggle), false},
		"not an object":   {types.StringValue("x"), false},
	} {
		if got := isDisabled(tc.check); got != tc.want {
			t.Errorf("%s: isDisabled = %v, want %v", name, got, tc.want)
		}
	}
}

// An unknown nested inside a known list element must become null, while known siblings stay.
func TestUnknownsToNull_nestedInsideListElement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	elemType := types.ObjectType{AttrTypes: map[string]attr.Type{"path": types.StringType, "name": types.StringType}}
	elem := types.ObjectValueMust(elemType.AttrTypes, map[string]attr.Value{"path": types.StringValue("p"), "name": types.StringUnknown()})
	in := types.ObjectValueMust(
		map[string]attr.Type{"enabled": types.BoolType, "reg_keys": types.ListType{ElemType: elemType}, "other": types.StringType},
		map[string]attr.Value{"enabled": types.BoolValue(false), "reg_keys": types.ListValueMust(elemType, []attr.Value{elem}), "other": types.StringUnknown()},
	)

	var diags diag.Diagnostics
	got := unknownsToNull(ctx, in, &diags)

	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	wantElem := types.ObjectValueMust(elemType.AttrTypes, map[string]attr.Value{"path": types.StringValue("p"), "name": types.StringNull()})
	want := types.ObjectValueMust(
		map[string]attr.Type{"enabled": types.BoolType, "reg_keys": types.ListType{ElemType: elemType}, "other": types.StringType},
		map[string]attr.Value{"enabled": types.BoolValue(false), "reg_keys": types.ListValueMust(elemType, []attr.Value{wantElem}), "other": types.StringNull()},
	)
	if !got.Equal(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The server never stores an empty list, so a list configured as [] reads back null; state keeps the [] or the apply is inconsistent.
func TestStateFromAPI_configuredEmptyListsAreKept(t *testing.T) {
	t.Parallel()

	const configured = `{
		"firewall": {"enabled": true, "negate": false, "anyVendor": true, "specificVendors": []},
		"deviceManagement": {"enabled": true, "negate": false, "systems": [{"name": "Azure AD", "domains": []}]},
		"serialNumber": {"enabled": true, "negate": false, "serials": ["a"]}
	}`
	const fromAPI = `{
		"firewall": {"enabled": true, "negate": false, "anyVendor": true},
		"deviceManagement": {"enabled": true, "negate": false, "systems": [{"name": "Azure AD"}]},
		"serialNumber": {"enabled": true, "negate": false, "serials": ["a"]}
	}`

	got := stateFrom(t, Response{Id: "g1", Attributes: decodeAttributes(t, fromAPI)}, gen.DeviceGroupModel{Attributes: plannedAttributes(t, configured)})

	assertAttributesEqual(t, got.Attributes, plannedAttributes(t, configured))
}

func TestStateFromAPI_unconfiguredListStaysNull(t *testing.T) {
	t.Parallel()

	const js = `{"firewall": {"enabled": true, "negate": false, "anyVendor": true}}`

	got := stateFrom(t, Response{Id: "g1", Attributes: decodeAttributes(t, js)}, gen.DeviceGroupModel{Attributes: plannedAttributes(t, js)})

	if v := attrAt(t, got.Attributes, "firewall.specific_vendors"); !v.IsNull() {
		t.Errorf("specific_vendors = %s, want null", v)
	}
}

// A [] in state does not hide values someone added outside Terraform.
func TestStateFromAPI_valuesFromAPIOverrideConfiguredEmptyList(t *testing.T) {
	t.Parallel()

	const configured = `{"firewall": {"enabled": true, "negate": false, "anyVendor": false, "specificVendors": []}}`
	const fromAPI = `{"firewall": {"enabled": true, "negate": false, "anyVendor": false, "specificVendors": ["Agnitum Ltd."]}}`

	got := stateFrom(t, Response{Id: "g1", Attributes: decodeAttributes(t, fromAPI)}, gen.DeviceGroupModel{Attributes: plannedAttributes(t, configured)})

	assertAttributesEqual(t, got.Attributes, plannedAttributes(t, fromAPI))
}
