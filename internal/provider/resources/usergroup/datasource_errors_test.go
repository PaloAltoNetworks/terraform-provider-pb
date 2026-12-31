// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
)

func TestDataSourceConstructorsAndMetadata(t *testing.T) {
	t.Parallel()
	if _, ok := NewDataSource().(*DataSource); !ok {
		t.Errorf("NewDataSource() = %T, want *DataSource", NewDataSource())
	}
	var resp datasource.MetadataResponse
	NewDataSource().Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "prismabrowser"}, &resp)
	if resp.TypeName != "prismabrowser_user_group" {
		t.Errorf("TypeName = %q, want prismabrowser_user_group", resp.TypeName)
	}
}

func TestDataSourceConfigure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := client.New("http://example.invalid", "token", "")

	t.Run("data source takes the provider client", func(t *testing.T) {
		t.Parallel()
		d := &DataSource{}
		var resp datasource.ConfigureResponse
		d.Configure(ctx, datasource.ConfigureRequest{ProviderData: c}, &resp)
		if resp.Diagnostics.HasError() || d.client.http != c {
			t.Errorf("client = %p, diagnostics = %q, want the provider client and no error", d.client.http, errorText(resp.Diagnostics))
		}
	})

	t.Run("data source ignores nil provider data", func(t *testing.T) {
		t.Parallel()
		d := &DataSource{}
		var resp datasource.ConfigureResponse
		d.Configure(ctx, datasource.ConfigureRequest{}, &resp)
		if resp.Diagnostics.HasError() || d.client.http != nil {
			t.Errorf("client = %p, diagnostics = %q, want no client and no error before the provider is configured", d.client.http, errorText(resp.Diagnostics))
		}
	})

	t.Run("data source rejects provider data of the wrong type", func(t *testing.T) {
		t.Parallel()
		d := &DataSource{}
		var resp datasource.ConfigureResponse
		d.Configure(ctx, datasource.ConfigureRequest{ProviderData: 42}, &resp)
		wantError(t, errorText(resp.Diagnostics), "Unexpected Configure Type", "int")
		if d.client.http != nil {
			t.Error("client was set from provider data of the wrong type")
		}
	})
}

func TestDataSourceReadErrors(t *testing.T) {
	t.Parallel()

	t.Run("a missing group says it was not found", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, nil)

		resp, _ := readDataSource(t, &DataSource{client: api}, "g1")

		wantError(t, errorText(resp.Diagnostics), "User Group not found", `"g1"`)
		wantCalls(t, srv, "GET /v1/user-groups/g1")
	})

	t.Run("a server error is reported as a failed read with the id", func(t *testing.T) {
		t.Parallel()
		_, api := newScripted(t, map[string]reply{
			"GET /v1/user-groups/g1": {http.StatusInternalServerError, `boom`},
		})

		resp, _ := readDataSource(t, &DataSource{client: api}, "g1")

		wantError(t, errorText(resp.Diagnostics), "Reading User Group failed", "g1", "500")
		if strings.Contains(errorText(resp.Diagnostics), "not found") {
			t.Errorf("diagnostics = %q, a 500 must not read as not found", errorText(resp.Diagnostics))
		}
	})

	t.Run("a failing members request is an error, not an empty user_ids", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"GET /v1/user-groups/g1":         {http.StatusOK, recordedResponse},
			"GET /v1/user-groups/g1/members": {http.StatusBadRequest, `bad preview header`},
		})

		resp, got := readDataSource(t, &DataSource{client: api}, "g1")

		wantError(t, errorText(resp.Diagnostics), "Reading User Group failed", "g1", "400")
		if !got.UserIds.IsNull() {
			t.Errorf("user_ids = %v, want it unset after a failed read", got.UserIds)
		}
		wantCalls(t, srv, "GET /v1/user-groups/g1", "GET /v1/user-groups/g1/members")
	})

	t.Run("a failed list is reported as a failed listing, and no group is read", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"GET /v1/user-groups": {http.StatusInternalServerError, `boom`},
		})

		resp, _ := readDataSourceByName(t, &DataSource{client: api}, "Eng")

		wantError(t, errorText(resp.Diagnostics), "Listing User Group failed", "500")
		wantCalls(t, srv, "GET /v1/user-groups")
	})

	t.Run("a page that says there is more but has no cursor is an error, not a partial list", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"GET /v1/user-groups": {http.StatusOK, `{"data":[{"id":"g1","name":"Eng"}],"pageInfo":{"hasNextPage":true}}`},
		})

		resp, _ := readDataSourceByName(t, &DataSource{client: api}, "Eng")

		wantError(t, errorText(resp.Diagnostics), "Listing User Group failed", "no cursor")
		wantCalls(t, srv, "GET /v1/user-groups")
	})

	t.Run("an empty id is rejected without a request", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, nil)

		resp, _ := readDataSource(t, &DataSource{client: api}, "")

		wantError(t, errorText(resp.Diagnostics), "Reading User Group failed", "id is empty")
		wantCalls(t, srv)
	})

	t.Run("a config that does not match the schema stops before any request", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, nil)
		d := &DataSource{client: api}

		var sch datasource.SchemaResponse
		d.Schema(context.Background(), datasource.SchemaRequest{}, &sch)
		resp := datasource.ReadResponse{State: tfsdk.State{Schema: sch.Schema}}
		d.Read(context.Background(), datasource.ReadRequest{Config: tfsdk.Config{Schema: resourceSchema(t).Schema, Raw: nullObject(t)}}, &resp)

		if !resp.Diagnostics.HasError() {
			t.Error("Read returned no error for an undecodable config")
		}
		wantCalls(t, srv)
	})
}
