// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_device_group"
)

func dataSourceStateFrom(t *testing.T, api Response) dsgen.DeviceGroupModel {
	t.Helper()
	var diags diag.Diagnostics
	got := DataSourceStateFromAPI(context.Background(), api, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	return got
}

func TestDataSourceStateFromAPI_topLevelFields(t *testing.T) {
	t.Parallel()

	got := dataSourceStateFrom(t, Response{
		Id: "dg1", Name: "laptops", Platform: "Desktop Browser",
		CreatedBy: "creator", UpdatedBy: "updater", CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-02-02T00:00:00Z",
	})

	for field, pair := range map[string][2]types.String{
		"id":         {got.Id, types.StringValue("dg1")},
		"name":       {got.Name, types.StringValue("laptops")},
		"platform":   {got.Platform, types.StringValue("Desktop Browser")},
		"created_by": {got.CreatedBy, types.StringValue("creator")},
		"updated_by": {got.UpdatedBy, types.StringValue("updater")},
		"created_at": {got.CreatedAt, types.StringValue("2026-01-01T00:00:00Z")},
		"updated_at": {got.UpdatedAt, types.StringValue("2026-02-02T00:00:00Z")},
	} {
		if !pair[0].Equal(pair[1]) {
			t.Errorf("%s = %s, want %s", field, pair[0], pair[1])
		}
	}
}

// The data source has no config to fold into, so every recorded check must arrive exactly as the resource would read it.
func TestDataSourceStateFromAPI_attributesMatchTheResource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for name, recorded := range map[string]string{
		"desktop":       recordedDesktopResponse,
		"desktop extra": recordedDesktopExtraResponse,
		"mobile":        recordedMobileResponse,
		"mobile extra":  recordedMobileExtraResponse,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := dataSourceStateFrom(t, decodeRecorded(t, recorded)).Attributes.ToTerraformValue(ctx)
			if err != nil {
				t.Fatal(err)
			}
			want, err := plannedAttributes(t, recordedAttributesJSON(t, recorded)).ToTerraformValue(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(want) {
				t.Errorf("attributes mismatch\n got: %s\nwant: %s", got, want)
			}
		})
	}
}

func TestDataSourceStateFromAPI_aCheckValue(t *testing.T) {
	t.Parallel()

	got := dataSourceStateFrom(t, decodeRecorded(t, recordedDesktopResponse))

	vendors := attrAt(t, got.Attributes, "firewall.specific_vendors")
	if want := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("Agnitum Ltd.")}); !vendors.Equal(want) {
		t.Errorf("firewall.specific_vendors = %s, want %s", vendors, want)
	}
}

func TestDataSourceStateFromAPI_devices(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		devices []string
		want    types.List
	}{
		"listed devices": {[]string{"d1", "d2"}, types.ListValueMust(types.StringType, []attr.Value{types.StringValue("d1"), types.StringValue("d2")})},
		"no devices":     {[]string{}, types.ListValueMust(types.StringType, []attr.Value{})},
		"missing key":    {nil, types.ListNull(types.StringType)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := dataSourceStateFrom(t, Response{Id: "dg1", Devices: tc.devices}).Devices
			if !got.Equal(tc.want) {
				t.Errorf("devices = %s, want %s", got, tc.want)
			}
		})
	}
}

// GET always returns attributes, so {} reads as an object of null checks and attributes.screen_lock stays addressable in HCL.
func TestDataSourceStateFromAPI_emptyAttributesIsAnObject(t *testing.T) {
	t.Parallel()

	got := dataSourceStateFrom(t, decodeRecorded(t, recordedMinimalResponse)).Attributes

	if got.IsNull() || got.IsUnknown() {
		t.Fatalf("attributes = %s, want a known object", got)
	}
	if v := attrAt(t, got, "screen_lock"); !v.IsNull() {
		t.Errorf("attributes.screen_lock = %s, want null", v)
	}
}

func TestDataSourceStateFromAPI_missingAttributesKeyReadsAsNull(t *testing.T) {
	t.Parallel()

	if got := dataSourceStateFrom(t, Response{Id: "dg1"}).Attributes; !got.IsNull() {
		t.Errorf("attributes = %s, want null", got)
	}
}

func dataSourceConfig(t *testing.T, id string) tfsdk.Config {
	t.Helper()
	ctx := context.Background()

	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(ctx, datasource.SchemaRequest{}, &resp)

	st := tfsdk.State{Schema: resp.Schema, Raw: tftypes.NewValue(resp.Schema.Type().TerraformType(ctx), nil)}
	m := dsgen.DeviceGroupModel{
		Id: types.StringValue(id), Name: types.StringNull(), Platform: types.StringNull(),
		CreatedBy: types.StringNull(), UpdatedBy: types.StringNull(), CreatedAt: types.StringNull(), UpdatedAt: types.StringNull(),
		Devices: types.ListNull(types.StringType), Attributes: dsgen.NewAttributesValueNull(),
	}
	if d := st.Set(ctx, &m); d.HasError() {
		t.Fatalf("building config: %v", d)
	}
	return tfsdk.Config{Schema: resp.Schema, Raw: st.Raw}
}

func readDataSource(t *testing.T, d *DataSource, id string) (datasource.ReadResponse, dsgen.DeviceGroupModel) {
	t.Helper()
	ctx := context.Background()

	cfg := dataSourceConfig(t, id)
	resp := datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema, Raw: tftypes.NewValue(cfg.Schema.Type().TerraformType(ctx), nil)}}
	d.Read(ctx, datasource.ReadRequest{Config: cfg}, &resp)

	var got dsgen.DeviceGroupModel
	if !resp.Diagnostics.HasError() {
		if diags := resp.State.Get(ctx, &got); diags.HasError() {
			t.Fatalf("reading state: %v", diags)
		}
	}
	return resp, got
}

func TestDataSourceRead(t *testing.T) {
	t.Parallel()

	t.Run("looks a group up by id and returns its devices", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser", Attributes: decodeAttributes(t, `{"screenLock":{"enabled":true,"negate":false}}`)})
		srv.devices["dg1"] = []string{"d1", "d2"}

		resp, got := readDataSource(t, &DataSource{client: r.client}, "dg1")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got.Name.ValueString() != "laptops" || got.Platform.ValueString() != "Desktop Browser" {
			t.Errorf("name, platform = %s, %s, want laptops, Desktop Browser", got.Name, got.Platform)
		}
		if want := types.ListValueMust(types.StringType, []attr.Value{types.StringValue("d1"), types.StringValue("d2")}); !got.Devices.Equal(want) {
			t.Errorf("devices = %s, want %s", got.Devices, want)
		}
		if v := attrAt(t, got.Attributes, "screen_lock.enabled"); !v.Equal(types.BoolValue(true)) {
			t.Errorf("attributes.screen_lock.enabled = %s, want true", v)
		}
		wantPaths(t, srv, "GET /v1/device-groups/dg1")
	})

	t.Run("an unknown id is an error that names it", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)

		resp, _ := readDataSource(t, &DataSource{client: r.client}, "missing")

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "Device Group not found") || !strings.Contains(msg, `"missing"`) {
			t.Errorf("diagnostics = %q, want a not-found error naming the id", msg)
		}
		wantPaths(t, srv, "GET /v1/device-groups/missing")
	})
}

func wantPaths(t *testing.T, srv *groupServer, want ...string) {
	t.Helper()
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if strings.Join(srv.paths, ",") != strings.Join(want, ",") {
		t.Errorf("requests = %q, want %q", srv.paths, want)
	}
}
