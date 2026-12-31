// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/datasource_device_group"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_device_group"
)

func decodeRecorded(t *testing.T, recorded string) Response {
	t.Helper()
	var api Response
	if err := json.Unmarshal([]byte(recorded), &api); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	return api
}

func TestResponse_decodesRecordedGroup(t *testing.T) {
	t.Parallel()

	got := decodeRecorded(t, recordedDesktopResponse)

	for field, pair := range map[string][2]string{
		"id":        {got.Id, "0DG01M4ZT5ZRDENZJ1F8SJAX5JPGM"},
		"name":      {got.Name, "tw54735-probe-8811de73-capture"},
		"platform":  {got.Platform, "Desktop Browser"},
		"createdBy": {got.CreatedBy, "0UR01KT6APX85XTXD7P05AMRN1W84"},
		"updatedBy": {got.UpdatedBy, "0UR01KT6APX85XTXD7P05AMRN1W84"},
		"createdAt": {got.CreatedAt, "2026-10-15T12:56:49Z"},
		"updatedAt": {got.UpdatedAt, "2026-10-15T12:56:49Z"},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %q, want %q", field, pair[0], pair[1])
		}
	}
	if got.Devices == nil || len(got.Devices) != 0 {
		t.Errorf("devices = %#v, want an empty non-nil list", got.Devices)
	}
	if got.Attributes == nil || got.Attributes.ScreenLock == nil || !got.Attributes.ScreenLock.Enabled {
		t.Errorf("attributes.screenLock = %+v, want an enabled check", got.Attributes)
	}
}

// Re-encoding catches a json tag the API does not use; together the fixtures set every field AttributeObject defines.
func TestAttributes_roundTripRecordedResponses(t *testing.T) {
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

			var raw struct {
				Attributes any `json:"attributes"`
			}
			if err := json.Unmarshal([]byte(recorded), &raw); err != nil {
				t.Fatalf("decoding raw: %v", err)
			}
			want, err := json.Marshal(dropEmptyLists(raw.Attributes))
			if err != nil {
				t.Fatalf("encoding want: %v", err)
			}

			testkit.AssertBodyJSON(t, decodeRecorded(t, recorded).Attributes, string(want))
		})
	}
}

func dropEmptyLists(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range v {
			if l, ok := e.([]any); ok && len(l) == 0 {
				continue
			}
			out[k] = dropEmptyLists(e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = dropEmptyLists(e)
		}
		return out
	}
	return v
}

// The server never stores an empty list, so [] on read means "not set" and must reflect to null, not to an empty list.
func TestAttributes_decodeEmptyListsAsNil(t *testing.T) {
	t.Parallel()

	got := decodeRecorded(t, recordedDesktopResponse).Attributes

	if v := got.OsVersion.Windows.Versions[0].Editions; v != nil {
		t.Errorf("os_version.windows.versions[0].editions = %#v, want nil", v)
	}
	if v := got.Registry.RegKeys[0].Values; v != nil {
		t.Errorf("registry.reg_keys[0].values = %#v, want nil", v)
	}
	if v := got.DeviceManufacturer.SelectedVendors[0].Models; v != nil {
		t.Errorf("device_manufacturer.selected_vendors[0].models = %#v, want nil", v)
	}
	if v := got.DeviceManufacturer.SelectedVendors[1].Models; !cmp.Equal(v, []string{"MacBook Pro"}) {
		t.Errorf("device_manufacturer.selected_vendors[1].models = %#v, want [MacBook Pro]", v)
	}
}

func TestAttributes_decodeNonEmptyListsAfterEmpty(t *testing.T) {
	t.Parallel()

	var got Attributes
	if err := json.Unmarshal([]byte(`{"registry":{"enabled":true,"regKeys":[{"path":"p","values":[{"name":"v"}]}]}}`), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	if v := got.Registry.RegKeys[0].Values; len(v) != 1 || v[0].Name != "v" {
		t.Errorf("registry.reg_keys[0].values = %#v, want the one value", v)
	}
}

func TestAttributes_decodeErrorsSurface(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"windows version": `{"osVersion":{"enabled":true,"windows":{"versions":[{"major":10}]}}}`,
		"registry key":    `{"registry":{"enabled":true,"regKeys":[{"path":1}]}}`,
		"vendor":          `{"deviceManufacturer":{"enabled":true,"selectedVendors":[{"manufacturer":1}]}}`,
	} {
		var got Attributes
		if err := json.Unmarshal([]byte(body), &got); err == nil {
			t.Errorf("%s: decoding a number into a string field succeeded, want an error", name)
		}
	}
}

func TestBody_shape(t *testing.T) {
	t.Parallel()

	testkit.AssertBodyJSON(t, Body{Name: "laptops", Platform: "Desktop Browser"},
		`{"name":"laptops","platform":"Desktop Browser"}`)

	negate := false
	testkit.AssertBodyJSON(t, Body{
		Name:       "laptops",
		Platform:   "Desktop Browser",
		Attributes: &Attributes{ScreenLock: &Toggle{Enabled: false, Negate: &negate}},
	}, `{"name":"laptops","platform":"Desktop Browser","attributes":{"screenLock":{"enabled":false,"negate":false}}}`)
}

// Every pointer and slice is populated before reflecting, because a nil one reflects to null without its struct ever being compared with the schema.
func TestAttributes_tagsMatchSchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var filled Attributes
	fillAll(reflect.ValueOf(&filled).Elem())

	if _, d := types.ObjectValueFrom(ctx, gen.AttributesValue{}.AttributeTypes(ctx), filled); d.HasError() {
		t.Errorf("resource schema: %v", d)
	}
	if _, d := types.ObjectValueFrom(ctx, dsgen.AttributesValue{}.AttributeTypes(ctx), filled); d.HasError() {
		t.Errorf("data source schema: %v", d)
	}
}

func fillAll(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillAll(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fillAll(v.Field(i))
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillAll(v.Index(0))
	}
}
