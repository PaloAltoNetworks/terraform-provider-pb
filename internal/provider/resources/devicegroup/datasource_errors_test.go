// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
)

func TestDataSourceConstructorAndMetadata(t *testing.T) {
	t.Parallel()
	if _, ok := NewDataSource().(*DataSource); !ok {
		t.Errorf("NewDataSource() = %T, want *DataSource", NewDataSource())
	}
	var resp datasource.MetadataResponse
	NewDataSource().Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "prismabrowser"}, &resp)
	if resp.TypeName != "prismabrowser_device_group" {
		t.Errorf("TypeName = %q, want prismabrowser_device_group", resp.TypeName)
	}
}

func TestDataSourceConfigure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := client.New("http://example.invalid", "token", "")

	t.Run("takes the provider client", func(t *testing.T) {
		t.Parallel()
		d := &DataSource{}
		var resp datasource.ConfigureResponse
		d.Configure(ctx, datasource.ConfigureRequest{ProviderData: c}, &resp)
		if resp.Diagnostics.HasError() || d.client.http != c {
			t.Errorf("client = %p, diagnostics = %q, want the provider client and no error", d.client.http, errorText(resp.Diagnostics))
		}
	})

	t.Run("ignores nil provider data", func(t *testing.T) {
		t.Parallel()
		d := &DataSource{}
		var resp datasource.ConfigureResponse
		d.Configure(ctx, datasource.ConfigureRequest{}, &resp)
		if resp.Diagnostics.HasError() || d.client.http != nil {
			t.Errorf("client = %p, diagnostics = %q, want no client and no error before the provider is configured", d.client.http, errorText(resp.Diagnostics))
		}
	})

	t.Run("rejects provider data of the wrong type", func(t *testing.T) {
		t.Parallel()
		d := &DataSource{}
		var resp datasource.ConfigureResponse
		d.Configure(ctx, datasource.ConfigureRequest{ProviderData: 42}, &resp)
		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "Unexpected Configure Type") || !strings.Contains(msg, "int") {
			t.Errorf("diagnostics = %q, want the wrong type named", msg)
		}
		if d.client.http != nil {
			t.Error("client was set from provider data of the wrong type")
		}
	})
}

func TestDataSourceReadErrors(t *testing.T) {
	t.Parallel()

	t.Run("a server error is a failed read with the id, not a not-found", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.fail[http.MethodGet] = http.StatusInternalServerError

		resp, _ := readDataSource(t, &DataSource{client: r.client}, "dg1")

		msg := errorText(resp.Diagnostics)
		if !strings.Contains(msg, "Reading Device Group failed") || !strings.Contains(msg, "dg1") || !strings.Contains(msg, "500") {
			t.Errorf("diagnostics = %q, want a failed read naming the id and the status", msg)
		}
		if strings.Contains(msg, "not found") {
			t.Errorf("diagnostics = %q, a 500 must not read as not found", msg)
		}
	})

	t.Run("an empty id is rejected without a request", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)

		resp, _ := readDataSource(t, &DataSource{client: r.client}, "")

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "id is empty") {
			t.Errorf("diagnostics = %q, want the empty id rejected", msg)
		}
		wantPaths(t, srv)
	})

	t.Run("a config that does not match the schema stops before any request", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		d := &DataSource{client: r.client}

		var sch datasource.SchemaResponse
		d.Schema(context.Background(), datasource.SchemaRequest{}, &sch)
		resp := datasource.ReadResponse{State: tfsdk.State{Schema: sch.Schema}}
		d.Read(context.Background(), datasource.ReadRequest{Config: tfsdk.Config{Schema: resourceSchema(t).Schema, Raw: nullObject(t)}}, &resp)

		if msg := errorText(resp.Diagnostics); msg == "" || strings.Contains(msg, "id is empty") {
			t.Errorf("diagnostics = %q, want the config decode error and no read attempt", msg)
		}
		wantPaths(t, srv)
	})
}
