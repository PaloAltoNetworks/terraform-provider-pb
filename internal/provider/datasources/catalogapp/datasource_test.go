// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package catalogapp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

const slack = `{
  "id": "0AP01KTSYH5BVXJK935KHVYC41",
  "name": "Slack",
  "description": "Team chat",
  "type": "catalog",
  "category": "Collaboration",
  "classification": "sanctioned",
  "tags": [{"id": "t1", "name": "chat"}],
  "metadata": {"created_by": "x"},
  "urls": ["*://slack.com/*"],
  "catalog_name": "Slack",
  "catalog_attributes": {"spoof_risk_level": "low", "soc2": true, "gdpr": null, "genai_types": ["text"]}
}`

func app(id, name, catalogName string) string {
	return fmt.Sprintf(`{"id":%q,"name":%q,"type":"catalog","urls":[],"tags":[],"catalog_name":%q}`, id, name, catalogName)
}

type fake struct {
	mu      sync.Mutex
	queries []string
}

func (f *fake) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.queries...)
}

// newFake serves one application at /catalog/<id> and the pages returned for each cursor at /catalog.
func newFake(t *testing.T, byID map[string]string, pages map[string]string) (*fake, API) {
	t.Helper()

	f := &fake{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/applications/type/catalog/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.queries = append(f.queries, r.URL.String())
		f.mu.Unlock()
		body, ok := byID[strings.TrimPrefix(r.URL.Path, "/v1/applications/type/catalog/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, body)
	})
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

func config(t *testing.T, id, name string) tfsdk.Config {
	t.Helper()
	s := schemaOf(t).Schema
	typ := tfObject(t)
	vals := map[string]tftypes.Value{}
	for name, at := range typ.AttributeTypes {
		vals[name] = tftypes.NewValue(at, nil)
	}
	if id != "" {
		vals["id"] = tftypes.NewValue(tftypes.String, id)
	}
	if name != "" {
		vals["name"] = tftypes.NewValue(tftypes.String, name)
	}
	return tfsdk.Config{Schema: s, Raw: tftypes.NewValue(typ, vals)}
}

func read(t *testing.T, api API, id, name string) (datasource.ReadResponse, types.Object) {
	t.Helper()

	cfg := config(t, id, name)
	resp := datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema, Raw: tftypes.NewValue(cfg.Schema.Type().TerraformType(context.Background()), nil)}}
	(&DataSource{client: api}).Read(context.Background(), datasource.ReadRequest{Config: cfg}, &resp)

	var got types.Object
	if !resp.Diagnostics.HasError() {
		if d := resp.State.Get(context.Background(), &got); d.HasError() {
			t.Fatalf("reading state: %v", d)
		}
	}
	return resp, got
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
	for _, name := range []string{"id", "name"} {
		a := s.Attributes[name]
		if a == nil || !a.IsOptional() || !a.IsComputed() || a.IsRequired() {
			t.Errorf("%s must be Optional and Computed: either one finds the application", name)
		}
	}
	for _, name := range []string{"catalog_name", "description", "category", "classification", "tags", "urls", "catalog_attributes"} {
		if a := s.Attributes[name]; a == nil || !a.IsComputed() || a.IsOptional() || a.IsRequired() {
			t.Errorf("%s must be Computed only: the catalog owns it", name)
		}
	}
	for _, name := range []string{"type", "metadata"} {
		if _, ok := s.Attributes[name]; ok {
			t.Errorf("%s is in the schema: it must stay in generator_config.yml ignores", name)
		}
	}
	if got := len((&DataSource{}).ConfigValidators(context.Background())); got != 1 {
		t.Errorf("%d config validators, want 1 (exactly one of id and name)", got)
	}
}

func TestStateFromAPI(t *testing.T) {
	t.Parallel()

	var a Application
	if err := json.Unmarshal([]byte(slack), &a); err != nil {
		t.Fatal(err)
	}
	var diags diag.Diagnostics
	obj := StateFromAPI(context.Background(), objectType(t), a, &diags)
	if diags.HasError() {
		t.Fatalf("StateFromAPI: %v", diags)
	}

	attrs := obj.Attributes()
	if got := str(t, attrs["catalog_name"]); got != "Slack" {
		t.Errorf("catalog_name = %q, want Slack", got)
	}
	if got := str(t, attrs["id"]); got != a.Id {
		t.Errorf("id = %q, want %q", got, a.Id)
	}
	inner := object(t, attrs["catalog_attributes"])
	ia := inner.Attributes()
	if got := str(t, ia["spoof_risk_level"]); got != "low" {
		t.Errorf("spoof_risk_level = %q, want low", got)
	}
	if got := ia["soc2"]; !got.Equal(types.BoolValue(true)) {
		t.Errorf("soc2 = %v, want true", got)
	}
	if !ia["gdpr"].IsNull() {
		t.Errorf("gdpr = %v, want null: the API had no data", ia["gdpr"])
	}
	if !ia["cjis"].IsNull() {
		t.Errorf("cjis = %v, want null: the key was absent", ia["cjis"])
	}
}

func TestStateFromAPI_emptyListsAreNotNull(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	obj := StateFromAPI(context.Background(), objectType(t), Application{Id: "x"}, &diags)
	if diags.HasError() {
		t.Fatalf("StateFromAPI: %v", diags)
	}
	for _, name := range []string{"tags", "urls"} {
		if obj.Attributes()[name].IsNull() {
			t.Errorf("%s is null, want an empty list", name)
		}
	}
	if !obj.Attributes()["catalog_attributes"].IsNull() {
		t.Error("catalog_attributes is not null, want null when the API sent none")
	}
}

func TestRead_byID(t *testing.T) {
	t.Parallel()

	f, api := newFake(t, map[string]string{"0AP1": slack}, nil)
	resp, got := read(t, api, "0AP1", "")
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read: %s", errorText(resp.Diagnostics))
	}
	if name := str(t, got.Attributes()["catalog_name"]); name != "Slack" {
		t.Errorf("catalog_name = %q, want Slack", name)
	}
	if calls := f.calls(); len(calls) != 1 || strings.Contains(calls[0], "includeCatalogAttributes") {
		t.Errorf("requests = %v, want one read without includeCatalogAttributes, which the endpoint rejects", calls)
	}
}

func TestRead_unknownID(t *testing.T) {
	t.Parallel()

	_, api := newFake(t, nil, nil)
	resp, _ := read(t, api, "missing", "")
	if text := errorText(resp.Diagnostics); !strings.Contains(text, `"missing"`) || !strings.Contains(text, "not found") {
		t.Errorf("diagnostics = %q, want a not-found error naming the id", text)
	}
}

func TestRead_byName(t *testing.T) {
	t.Parallel()

	t.Run("picks the exact match out of a substring search, across pages, ignoring case", func(t *testing.T) {
		t.Parallel()
		f, api := newFake(t, nil, map[string]string{
			"":   pageJSON("c2", app("0AP1", "Slack Scheduler", "slack-scheduler")),
			"c2": pageJSON("", app("0AP2", "Slack", "slack")),
		})
		resp, got := read(t, api, "", "slack")
		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if id := str(t, got.Attributes()["id"]); id != "0AP2" {
			t.Errorf("id = %q, want 0AP2", id)
		}
		if calls := f.calls(); len(calls) != 2 || !strings.Contains(calls[0], "name=slack") || !strings.Contains(calls[1], "cursor=c2") {
			t.Errorf("requests = %v, want a name search followed by its second page", calls)
		}
	})

	t.Run("no match is an error that says the name must be exact", func(t *testing.T) {
		t.Parallel()
		_, api := newFake(t, nil, map[string]string{"": pageJSON("", app("0AP1", "Slack Scheduler", "slack-scheduler"))})
		resp, _ := read(t, api, "", "Slack")
		if text := errorText(resp.Diagnostics); !strings.Contains(text, `"Slack"`) || !strings.Contains(text, "exactly") {
			t.Errorf("diagnostics = %q, want an error naming Slack and saying it must match exactly", text)
		}
	})

	t.Run("several matches is an error listing their ids", func(t *testing.T) {
		t.Parallel()
		_, api := newFake(t, nil, map[string]string{"": pageJSON("", app("0AP1", "Slack", "slack"), app("0AP2", "SLACK", "slack-2"))})
		resp, _ := read(t, api, "", "Slack")
		if text := errorText(resp.Diagnostics); !strings.Contains(text, "0AP1") || !strings.Contains(text, "0AP2") {
			t.Errorf("diagnostics = %q, want an error listing both ids", text)
		}
	})
}

func TestSearch_refusesACursorlessNextPage(t *testing.T) {
	t.Parallel()

	_, api := newFake(t, nil, map[string]string{"": `{"data":[],"pageInfo":{"hasNextPage":true}}`})
	if _, err := api.Search(context.Background(), "x"); err == nil {
		t.Error("Search returned no error for a next page with no cursor, want a refusal")
	}
}

func objectType(t *testing.T) types.ObjectType {
	t.Helper()
	typ, ok := schemaOf(t).Schema.Type().(types.ObjectType)
	if !ok {
		t.Fatal("the schema type is not an object")
	}
	return typ
}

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
