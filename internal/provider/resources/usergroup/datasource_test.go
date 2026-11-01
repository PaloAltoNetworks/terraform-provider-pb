// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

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

func dataSourceConfig(t *testing.T, id string) tfsdk.Config {
	t.Helper()

	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(context.Background(), datasource.SchemaRequest{}, &resp)

	raw := tftypes.NewValue(resp.Schema.Type().TerraformType(context.Background()), nil)
	st := tfsdk.State{Schema: resp.Schema, Raw: raw}
	m := DataSourceModel{Id: types.StringValue(id), Name: types.StringNull(), UserIds: types.SetNull(types.StringType)}
	if d := st.Set(context.Background(), &m); d.HasError() {
		t.Fatalf("building config: %v", d)
	}
	return tfsdk.Config{Schema: resp.Schema, Raw: st.Raw}
}

func readDataSource(t *testing.T, d *DataSource, id string) (datasource.ReadResponse, DataSourceModel) {
	t.Helper()

	cfg := dataSourceConfig(t, id)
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
