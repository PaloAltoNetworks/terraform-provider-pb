// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestDataSourceSchema(t *testing.T) {
	t.Parallel()

	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(context.Background(), datasource.SchemaRequest{}, &resp)
	attrs := resp.Schema.Attributes

	for _, name := range []string{"id", "name"} {
		if a := attrs[name]; a == nil || !a.IsOptional() || !a.IsComputed() {
			t.Errorf("%s must be Optional and Computed: either one is the lookup key and the other is read back", name)
		}
	}
	if a := attrs["user_ids"]; a == nil || !a.IsComputed() || a.IsRequired() || a.IsOptional() {
		t.Error("user_ids must be Computed only: the server owns it")
	}
	if _, ok := attrs["user_ids"].(schema.SetAttribute); !ok {
		t.Errorf("user_ids is %T, want a set: the server returns members in its own order", attrs["user_ids"])
	}
	for _, name := range []string{"created_at", "last_updated"} {
		if _, ok := attrs[name]; ok {
			t.Errorf("%s is in the data source schema: it must stay in generator_config.yml ignores", name)
		}
	}
}

func TestDataSourceStateFromAPI(t *testing.T) {
	t.Parallel()

	api := decodeResponse(t)
	api.UserIds = []string{"u1", "u2"}
	var diags diag.Diagnostics
	got := DataSourceStateFromAPI(context.Background(), api, &diags)
	want := DataSourceModel{
		Id:      types.StringValue("0UG01KTSYH5BVXJK935KHVYC413VT"),
		Name:    types.StringValue("DL John Doe - All"),
		UserIds: idSet("u1", "u2"),
	}
	if diags.HasError() || !got.UserIds.Equal(want.UserIds) || got.Id != want.Id || got.Name != want.Name {
		t.Errorf("state = %+v, want %+v (diags %v)", got, want, diags)
	}

	api.UserIds = nil
	if empty := DataSourceStateFromAPI(context.Background(), api, &diags); !empty.UserIds.Equal(idSet()) {
		t.Errorf("an empty group read back user_ids = %v, want an empty set", empty.UserIds)
	}
}

func dataSourceConfig(t *testing.T, id, name types.String) tfsdk.Config {
	t.Helper()

	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(context.Background(), datasource.SchemaRequest{}, &resp)

	raw := tftypes.NewValue(resp.Schema.Type().TerraformType(context.Background()), nil)
	st := tfsdk.State{Schema: resp.Schema, Raw: raw}
	m := DataSourceModel{Id: id, Name: name, UserIds: types.SetNull(types.StringType)}
	if d := st.Set(context.Background(), &m); d.HasError() {
		t.Fatalf("building config: %v", d)
	}
	return tfsdk.Config{Schema: resp.Schema, Raw: st.Raw}
}

func readDataSource(t *testing.T, d *DataSource, id string) (datasource.ReadResponse, DataSourceModel) {
	t.Helper()
	return readDataSourceConfig(t, d, dataSourceConfig(t, types.StringValue(id), types.StringNull()))
}

func readDataSourceByName(t *testing.T, d *DataSource, name string) (datasource.ReadResponse, DataSourceModel) {
	t.Helper()
	return readDataSourceConfig(t, d, dataSourceConfig(t, types.StringNull(), types.StringValue(name)))
}

func readDataSourceConfig(t *testing.T, d *DataSource, cfg tfsdk.Config) (datasource.ReadResponse, DataSourceModel) {
	t.Helper()

	resp := datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema, Raw: tftypes.NewValue(cfg.Schema.Type().TerraformType(context.Background()), nil)}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, &resp)

	var got DataSourceModel
	if !resp.Diagnostics.HasError() {
		if diags := resp.State.Get(context.Background(), &got); diags.HasError() {
			t.Fatalf("reading state: %v", diags)
		}
	}
	return resp, got
}

func TestDataSourceConfigValidatorsWantExactlyOneKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for name, tc := range map[string]struct {
		id, name types.String
		errors   int
	}{
		"id only":      {types.StringValue("g1"), types.StringNull(), 0},
		"name only":    {types.StringNull(), types.StringValue("team"), 0},
		"unknown name": {types.StringNull(), types.StringUnknown(), 0},
		"both":         {types.StringValue("g1"), types.StringValue("team"), 1},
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
		srv.seed("g1", "Engineering")
		srv.seed("g2", "Eng", "u1")
		srv.seed("g3", "eng")

		resp, got := readDataSourceByName(t, &DataSource{client: r.client}, "Eng")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got.Id.ValueString() != "g2" || got.Name.ValueString() != "Eng" || !got.UserIds.Equal(idSet("u1")) {
			t.Errorf("state = %+v, want id g2, name Eng and member u1", got)
		}
		if len(srv.lists) != 1 || srv.lists[0].Get("configurationVersion") != "draft" {
			t.Errorf("list queries = %v, want one, on the draft version the GET by id reads", srv.lists)
		}
	})

	t.Run("pages until the last one, so a match on a later page is found", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.listLimit = 1
		srv.seed("g1", "Engineering")
		srv.seed("g2", "Eng")

		resp, got := readDataSourceByName(t, &DataSource{client: r.client}, "Eng")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got.Id.ValueString() != "g2" {
			t.Errorf("id = %s, want g2", got.Id)
		}
		if len(srv.lists) != 2 || srv.lists[1].Get("cursor") != "g1" {
			t.Errorf("list queries = %v, want two, the second from cursor g1", srv.lists)
		}
		for i, q := range srv.lists {
			if got := q.Get("includeTotalCount"); got != "false" {
				t.Errorf("list page %d includeTotalCount = %q, want false: the lookup never reads the count", i, got)
			}
		}
	})

	t.Run("no exact match is an error that names the value", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g1", "Engineering")

		resp, _ := readDataSourceByName(t, &DataSource{client: r.client}, "Engine")

		wantError(t, errorText(resp.Diagnostics), "User Group not found", `named "Engine"`)
	})

	t.Run("several exact matches is an error that lists their ids", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g1", "Eng")
		srv.seed("g2", "Eng")

		resp, _ := readDataSourceByName(t, &DataSource{client: r.client}, "Eng")

		wantError(t, errorText(resp.Diagnostics), "Several User Groups match", "g1, g2")
	})
}

func TestDataSourceRead(t *testing.T) {
	t.Parallel()

	t.Run("looks a group up by id and returns its members", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g1", "team", "u1", "u2")
		d := &DataSource{client: r.client}

		resp, got := readDataSource(t, d, "g1")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got.Id.ValueString() != "g1" || got.Name.ValueString() != "team" || !got.UserIds.Equal(idSet("u1", "u2")) {
			t.Errorf("state = %+v, want id g1, name team and members u1, u2", got)
		}
	})

	t.Run("an unknown id is an error that names it", func(t *testing.T) {
		t.Parallel()
		_, r := newGroupServer(t)
		d := &DataSource{client: r.client}

		resp, _ := readDataSource(t, d, "missing")

		if !resp.Diagnostics.HasError() || !strings.Contains(errorText(resp.Diagnostics), `"missing"`) {
			t.Errorf("diagnostics = %q, want an error naming the id", errorText(resp.Diagnostics))
		}
	})
}
