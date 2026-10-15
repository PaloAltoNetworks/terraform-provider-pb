// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_user_group"
)

func TestDataSourceStateFromAPI(t *testing.T) {
	t.Parallel()

	got := DataSourceStateFromAPI(decodeResponse(t))
	want := dsgen.UserGroupModel{
		Id:          types.StringValue("0UG01KTSYH5BVXJK935KHVYC413VT"),
		Name:        types.StringValue("DL Sagi Yosef - All"),
		CreatedAt:   types.StringValue("2026-06-10T23:40:24Z"),
		LastUpdated: types.StringValue("2026-06-10T23:40:24Z"),
	}
	if got != want {
		t.Errorf("state = %+v, want %+v", got, want)
	}
}

func dataSourceConfig(t *testing.T, id string) tfsdk.Config {
	t.Helper()

	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(context.Background(), datasource.SchemaRequest{}, &resp)

	raw := tftypes.NewValue(resp.Schema.Type().TerraformType(context.Background()), nil)
	st := tfsdk.State{Schema: resp.Schema, Raw: raw}
	m := dsgen.UserGroupModel{
		Id: types.StringValue(id), Name: types.StringNull(),
		CreatedAt: types.StringNull(), LastUpdated: types.StringNull(),
	}
	if d := st.Set(context.Background(), &m); d.HasError() {
		t.Fatalf("building config: %v", d)
	}
	return tfsdk.Config{Schema: resp.Schema, Raw: st.Raw}
}

func readDataSource(t *testing.T, d *DataSource, id string) (datasource.ReadResponse, dsgen.UserGroupModel) {
	t.Helper()

	cfg := dataSourceConfig(t, id)
	resp := datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema, Raw: tftypes.NewValue(cfg.Schema.Type().TerraformType(context.Background()), nil)}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, &resp)

	var got dsgen.UserGroupModel
	if !resp.Diagnostics.HasError() {
		if diags := resp.State.Get(context.Background(), &got); diags.HasError() {
			t.Fatalf("reading state: %v", diags)
		}
	}
	return resp, got
}

func TestDataSourceRead(t *testing.T) {
	t.Parallel()

	t.Run("looks a group up by id without paging its members", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g1", "team", "u1", "u2")
		d := &DataSource{client: r.client}

		resp, got := readDataSource(t, d, "g1")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got.Id.ValueString() != "g1" || got.Name.ValueString() != "team" || got.CreatedAt.ValueString() == "" || got.LastUpdated.ValueString() == "" {
			t.Errorf("state = %+v, want id, name and both timestamps filled", got)
		}
		if srv.userGets != 0 {
			t.Errorf("GET /v1/users called %d times, want 0: the data source has no members attribute", srv.userGets)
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
