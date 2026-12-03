// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package catalogapps

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

type fake struct {
	mu      sync.Mutex
	queries []string
}

func (f *fake) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.queries...)
}

// newFake serves the page returned for each cursor at the catalog listing.
func newFake(t *testing.T, pages map[string]string) (*fake, API) {
	t.Helper()

	f := &fake{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/applications/type/catalog", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.queries = append(f.queries, r.URL.String())
		f.mu.Unlock()
		fmt.Fprint(w, pages[r.URL.Query().Get("cursor")])
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return f, API{http: client.New(srv.URL, "token")}
}

func app(id, catalogName string) string {
	return fmt.Sprintf(`{"id":%q,"name":%q,"type":"catalog","metadata":{"created_by":"x"},"urls":["*://x.com/*"],"tags":[],"catalog_name":%q,"catalog_attributes":{"soc2":true}}`, id, catalogName, catalogName)
}

func pageJSON(next string, apps ...string) string {
	info := `{"hasNextPage":false}`
	if next != "" {
		info = fmt.Sprintf(`{"hasNextPage":true,"cursor":%q}`, next)
	}
	return fmt.Sprintf(`{"data":[%s],"pageInfo":%s}`, strings.Join(apps, ","), info)
}

func schemaOf(t *testing.T) datasource.SchemaResponse {
	t.Helper()
	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(context.Background(), datasource.SchemaRequest{}, &resp)
	return resp
}

func read(t *testing.T, api API, name string) (datasource.ReadResponse, []types.Object) {
	t.Helper()

	s := schemaOf(t).Schema
	typ := tfObject(t)
	cfg := tfsdk.Config{Schema: s, Raw: tftypes.NewValue(typ, map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, name),
		"data": tftypes.NewValue(typ.AttributeTypes["data"], nil),
	})}
	resp := datasource.ReadResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(typ, nil)}}
	(&DataSource{client: api}).Read(context.Background(), datasource.ReadRequest{Config: cfg}, &resp)

	var rows []types.Object
	if !resp.Diagnostics.HasError() {
		var got types.List
		if d := resp.State.GetAttribute(context.Background(), pathData, &got); d.HasError() {
			t.Fatalf("reading state: %v", d)
		}
		for _, e := range got.Elements() {
			o := object(t, e)
			rows = append(rows, o)
		}
	}
	return resp, rows
}

func errorText(d diag.Diagnostics) string {
	var b strings.Builder
	for _, e := range d.Errors() {
		b.WriteString(e.Summary() + ": " + e.Detail() + "\n")
	}
	return b.String()
}

func TestSchema(t *testing.T) {
	t.Parallel()

	s := schemaOf(t).Schema
	if name := s.Attributes["name"]; name == nil || !name.IsRequired() {
		t.Error("name must be Required: without it a read would walk the whole catalog")
	}
	if data := s.Attributes["data"]; data == nil || !data.IsComputed() || data.IsOptional() {
		t.Error("data must be Computed only: it is the search result")
	}
	for _, name := range []string{"classification", "tag_id", "tag_name", "url", "cursor", "limit", "page_info", "include_catalog_attributes"} {
		if _, ok := s.Attributes[name]; ok {
			t.Errorf("%s is in the schema: only name is exposed, so it must stay in generator_config.yml ignores", name)
		}
	}
}

func TestRead_walksEveryPageOfTheSearch(t *testing.T) {
	t.Parallel()

	f, api := newFake(t, map[string]string{
		"":   pageJSON("c2", app("0AP1", "Slack")),
		"c2": pageJSON("", app("0AP2", "Slack Enterprise")),
	})
	resp, rows := read(t, api, "Slack")
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %s", errorText(resp.Diagnostics))
	}
	if len(rows) != 2 {
		t.Fatalf("%d rows, want 2 (one per page)", len(rows))
	}
	if id := str(t, rows[1].Attributes()["id"]); id != "0AP2" {
		t.Errorf("second row id = %q, want 0AP2", id)
	}
	calls := f.calls()
	if len(calls) != 2 || !strings.Contains(calls[0], "name=Slack") || !strings.Contains(calls[0], "includeCatalogAttributes=true") || !strings.Contains(calls[1], "cursor=c2") {
		t.Errorf("requests = %v, want a name search asking for catalog attributes, then its second page", calls)
	}
}

func TestRead_noMatchIsAnEmptyList(t *testing.T) {
	t.Parallel()

	_, api := newFake(t, map[string]string{"": pageJSON("")})
	resp, rows := read(t, api, "nothing like this")
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %s", errorText(resp.Diagnostics))
	}
	if len(rows) != 0 {
		t.Errorf("%d rows, want none", len(rows))
	}
	var data types.List
	resp.State.GetAttribute(context.Background(), pathData, &data)
	if data.IsNull() {
		t.Error("data is null, want an empty list so `for` expressions over it work")
	}
}

func TestSearch_refusesACursorlessNextPage(t *testing.T) {
	t.Parallel()

	_, api := newFake(t, map[string]string{"": `{"data":[],"pageInfo":{"hasNextPage":true}}`})
	if _, err := api.Search(context.Background(), "x"); err == nil {
		t.Error("Search returned no error for a next page with no cursor, want a refusal")
	}
}

func TestStateFromAPI_rowsKeepCatalogAttributes(t *testing.T) {
	t.Parallel()

	_, api := newFake(t, map[string]string{"": pageJSON("", app("0AP1", "Slack"))})
	_, rows := read(t, api, "Slack")
	if len(rows) != 1 {
		t.Fatalf("%d rows, want 1", len(rows))
	}
	if rows[0].Attributes()["catalog_attributes"].IsNull() {
		t.Error("catalog_attributes is null, want the attributes the API sent")
	}
	if tags := rows[0].Attributes()["tags"]; tags.IsNull() {
		t.Error("tags is null, want an empty list")
	}
}

var pathData = path.Root("data")

func tfObject(t *testing.T) tftypes.Object {
	t.Helper()
	typ, ok := schemaOf(t).Schema.Type().TerraformType(context.Background()).(tftypes.Object)
	if !ok {
		t.Fatal("the schema type is not an object")
	}
	return typ
}

func str(t *testing.T, v attr.Value) string {
	t.Helper()
	s, ok := v.(types.String)
	if !ok {
		t.Fatalf("%v is %T, want a string", v, v)
	}
	return s.ValueString()
}

// object turns a nested attribute of any generated object type into a plain object.
func object(t *testing.T, v attr.Value) types.Object {
	t.Helper()
	o, ok := v.(interface {
		ToObjectValue(context.Context) (types.Object, diag.Diagnostics)
	})
	if !ok {
		t.Fatalf("%v is %T, want an object value", v, v)
	}
	obj, d := o.ToObjectValue(context.Background())
	if d.HasError() {
		t.Fatalf("converting to an object: %v", d)
	}
	return obj
}
