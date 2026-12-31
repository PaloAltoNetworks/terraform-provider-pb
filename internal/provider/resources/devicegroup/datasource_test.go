// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/datasource_device_group"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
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
	})

	for field, pair := range map[string][2]types.String{
		"id":       {got.Id, types.StringValue("dg1")},
		"name":     {got.Name, types.StringValue("laptops")},
		"platform": {got.Platform, types.StringValue("Desktop Browser")},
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

func dataSourceConfig(t *testing.T, id, name types.String) tfsdk.Config {
	t.Helper()
	ctx := context.Background()

	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(ctx, datasource.SchemaRequest{}, &resp)

	st := tfsdk.State{Schema: resp.Schema, Raw: tftypes.NewValue(resp.Schema.Type().TerraformType(ctx), nil)}
	m := dsgen.DeviceGroupModel{
		Id: id, Name: name, Platform: types.StringNull(),
		Devices: types.ListNull(types.StringType), Attributes: dsgen.NewAttributesValueNull(),
	}
	if d := st.Set(ctx, &m); d.HasError() {
		t.Fatalf("building config: %v", d)
	}
	return tfsdk.Config{Schema: resp.Schema, Raw: st.Raw}
}

func readDataSource(t *testing.T, d *DataSource, id string) (datasource.ReadResponse, dsgen.DeviceGroupModel) {
	t.Helper()
	return readDataSourceConfig(t, d, dataSourceConfig(t, types.StringValue(id), types.StringNull()))
}

func readDataSourceByName(t *testing.T, d *DataSource, name string) (datasource.ReadResponse, dsgen.DeviceGroupModel) {
	t.Helper()
	return readDataSourceConfig(t, d, dataSourceConfig(t, types.StringNull(), types.StringValue(name)))
}

func readDataSourceConfig(t *testing.T, d *DataSource, cfg tfsdk.Config) (datasource.ReadResponse, dsgen.DeviceGroupModel) {
	t.Helper()
	ctx := context.Background()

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

func TestDataSourceSchemaLookupKeys(t *testing.T) {
	t.Parallel()

	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(context.Background(), datasource.SchemaRequest{}, &resp)

	for _, name := range []string{"id", "name"} {
		a, ok := resp.Schema.Attributes[name].(schema.StringAttribute)
		if !ok || !a.Optional || !a.Computed {
			t.Errorf("%s = %#v, want an Optional and Computed string: either one is the lookup key and the other is read back", name, resp.Schema.Attributes[name])
		}
	}
}

func TestDataSourceConfigValidatorsWantExactlyOneKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for name, tc := range map[string]struct {
		id, name types.String
		errors   int
	}{
		"id only":      {types.StringValue("dg1"), types.StringNull(), 0},
		"name only":    {types.StringNull(), types.StringValue("laptops"), 0},
		"unknown name": {types.StringNull(), types.StringUnknown(), 0},
		"both":         {types.StringValue("dg1"), types.StringValue("laptops"), 1},
		"neither":      {types.StringNull(), types.StringNull(), 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := dataSourceConfig(t, tc.id, tc.name)
			var diags diag.Diagnostics
			for _, v := range (&DataSource{}).ConfigValidators(ctx) {
				resp := &datasource.ValidateConfigResponse{}
				v.ValidateDataSource(ctx, datasource.ValidateConfigRequest{Config: cfg}, resp)
				diags.Append(resp.Diagnostics...)
			}
			if got := len(diags.Errors()); got != tc.errors {
				t.Errorf("errors = %v, want %d", diags.Errors(), tc.errors)
			}
		})
	}
}

func TestDataSourceReadByName(t *testing.T) {
	t.Parallel()

	t.Run("a name is matched exactly, so a longer name or another case does not count", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "Engineering", Platform: "Desktop Browser"})
		srv.seed("dg2", Body{Name: "Eng", Platform: "Desktop Browser"})
		srv.seed("dg3", Body{Name: "eng", Platform: "Desktop Browser"})

		resp, got := readDataSourceByName(t, &DataSource{client: r.client}, "Eng")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got.Id.ValueString() != "dg2" || got.Name.ValueString() != "Eng" {
			t.Errorf("id, name = %s, %s, want dg2, Eng", got.Id, got.Name)
		}
		wantPaths(t, srv, "GET /v1/device-groups", "GET /v1/device-groups/dg2")
		q := srv.queries[0]
		if q.Get("deviceGroup.name") != "Eng" || q.Get("configurationVersion") != "draft" {
			t.Errorf("list query = %v, want deviceGroup.name=Eng and the draft version the GET by id reads", q)
		}
	})

	t.Run("pages until the last one, so a match on a later page is found", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.listLimit = 1
		srv.seed("dg1", Body{Name: "Engineering", Platform: "Desktop Browser"})
		srv.seed("dg2", Body{Name: "Eng", Platform: "Desktop Browser"})

		resp, got := readDataSourceByName(t, &DataSource{client: r.client}, "Eng")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got.Id.ValueString() != "dg2" {
			t.Errorf("id = %s, want dg2", got.Id)
		}
		wantPaths(t, srv, "GET /v1/device-groups", "GET /v1/device-groups", "GET /v1/device-groups/dg2")
		if c := srv.queries[1].Get("cursor"); c != "dg1" {
			t.Errorf("second page cursor = %q, want dg1, the last id of the first page", c)
		}
		for i, q := range srv.queries[:2] {
			if got := q.Get("includeTotalCount"); got != "false" {
				t.Errorf("list page %d includeTotalCount = %q, want false: the lookup never reads the count", i, got)
			}
		}
	})

	t.Run("no exact match is an error that names the value", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "Engineering", Platform: "Desktop Browser"})

		resp, _ := readDataSourceByName(t, &DataSource{client: r.client}, "Engine")

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "Device Group not found") || !strings.Contains(msg, `named "Engine"`) {
			t.Errorf("diagnostics = %q, want a not-found error naming the name", msg)
		}
		wantPaths(t, srv, "GET /v1/device-groups")
	})

	t.Run("several exact matches is an error that lists their ids", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "Eng", Platform: "Desktop Browser"})
		srv.seed("dg2", Body{Name: "Eng", Platform: "Mobile Browser"})

		resp, _ := readDataSourceByName(t, &DataSource{client: r.client}, "Eng")

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "Several Device Groups match") || !strings.Contains(msg, "dg1, dg2") {
			t.Errorf("diagnostics = %q, want an error listing dg1 and dg2", msg)
		}
		wantPaths(t, srv, "GET /v1/device-groups")
	})

	t.Run("a failed list is reported as a failed listing", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.fail[http.MethodGet] = http.StatusInternalServerError

		resp, _ := readDataSourceByName(t, &DataSource{client: r.client}, "Eng")

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "Listing Device Group failed") || !strings.Contains(msg, "500") {
			t.Errorf("diagnostics = %q, want a failed listing with the status", msg)
		}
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

// A row created or deleted while paging shifts the cursor window, so the same
// group can come back on two pages; it is still one match.
func TestIDsByNameCountsARowRepeatedAcrossPagesOnce(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") == "" {
			fmt.Fprint(w, `{"data":[{"id":"g1","name":"Eng"}],"pageInfo":{"hasNextPage":true,"cursor":"c2"}}`)
			return
		}
		fmt.Fprint(w, `{"data":[{"id":"g1","name":"Eng"}],"pageInfo":{"hasNextPage":false,"cursor":null}}`)
	}))
	t.Cleanup(srv.Close)

	ids, err := NewAPI(client.New(srv.URL, "token", "")).IDsByName(context.Background(), "Eng")
	if err != nil {
		t.Fatalf("IDsByName: %v", err)
	}
	if !slices.Equal(ids, []string{"g1"}) {
		t.Errorf("ids = %v, want [g1]", ids)
	}
}
