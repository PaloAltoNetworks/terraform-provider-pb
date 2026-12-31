// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package user

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
)

// userServer is an in-memory users API with the server's behaviour: user.email matches exactly, the list leaves out deleted users while GET by id returns them, and a page ends at the cursor of its last id.
type userServer struct {
	mu      sync.Mutex
	users   map[string]Response
	deleted map[string]bool
	paths   []string
	queries []url.Values

	// listLimit caps a list page below the limit the client asks for, so a test can make it page.
	listLimit int
	fail      int
}

func newUserServer(t *testing.T) (*userServer, *DataSource) {
	t.Helper()
	s := &userServer{users: map[string]Response{}, deleted: map[string]bool{}}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/users", s.list)
	mux.HandleFunc("/v1/users/", s.item)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return s, &DataSource{client: NewAPI(client.New(srv.URL, "token", ""))}
}

func (s *userServer) seed(u Response) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[u.Id] = u
}

func (s *userServer) list(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.paths = append(s.paths, "GET /v1/users")
	q := r.URL.Query()
	s.queries = append(s.queries, q)
	if s.fail != 0 {
		w.WriteHeader(s.fail)
		fmt.Fprint(w, `{"message":"An unexpected error occurred"}`)
		return
	}

	limit, _ := strconv.Atoi(q.Get("limit"))
	if s.listLimit > 0 && s.listLimit < limit {
		limit = s.listLimit
	}

	ids := []string{}
	for id, u := range s.users {
		if !s.deleted[id] && u.Email == q.Get("user.email") && id > q.Get("cursor") {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	hasNext := len(ids) > limit
	if hasNext {
		ids = ids[:limit]
	}

	rows := []Response{}
	cursor := ""
	for _, id := range ids {
		rows = append(rows, s.users[id])
		cursor = id
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": rows, "pageInfo": map[string]any{"hasNextPage": hasNext, "cursor": cursor}})
}

func (s *userServer) item(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.paths = append(s.paths, r.Method+" "+r.URL.EscapedPath())
	u, ok := s.users[strings.TrimPrefix(r.URL.Path, "/v1/users/")]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error":{"message":"User not found"}}`)
		return
	}
	_ = json.NewEncoder(w).Encode(u)
}

func wantPaths(t *testing.T, s *userServer, want ...string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(s.paths, want) {
		t.Errorf("requests = %q, want %q", s.paths, want)
	}
}

func dataSourceConfig(t *testing.T, id, email types.String) tfsdk.Config {
	t.Helper()
	ctx := context.Background()

	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(ctx, datasource.SchemaRequest{}, &resp)

	st := tfsdk.State{Schema: resp.Schema, Raw: tftypes.NewValue(resp.Schema.Type().TerraformType(ctx), nil)}
	m := DataSourceModel{
		Id: id, Email: email, Name: types.StringNull(), Status: types.StringNull(), ExternalId: types.StringNull(), ProfilePictureUrl: types.StringNull(),
		DeviceIds: types.SetNull(types.StringType), UserGroups: types.SetNull(userGroupType),
	}
	if d := st.Set(ctx, &m); d.HasError() {
		t.Fatalf("building config: %v", d)
	}
	return tfsdk.Config{Schema: resp.Schema, Raw: st.Raw}
}

func readDataSource(t *testing.T, d *DataSource, cfg tfsdk.Config) (datasource.ReadResponse, DataSourceModel) {
	t.Helper()
	ctx := context.Background()

	resp := datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema, Raw: tftypes.NewValue(cfg.Schema.Type().TerraformType(ctx), nil)}}
	d.Read(ctx, datasource.ReadRequest{Config: cfg}, &resp)

	var got DataSourceModel
	if !resp.Diagnostics.HasError() {
		if diags := resp.State.Get(ctx, &got); diags.HasError() {
			t.Fatalf("reading state: %v", diags)
		}
	}
	return resp, got
}

func byID(t *testing.T, id string) tfsdk.Config {
	return dataSourceConfig(t, types.StringValue(id), types.StringNull())
}

func byEmail(t *testing.T, email string) tfsdk.Config {
	return dataSourceConfig(t, types.StringNull(), types.StringValue(email))
}

func errorText(d diag.Diagnostics) string {
	var b strings.Builder
	for _, e := range d.Errors() {
		b.WriteString(e.Summary() + ": " + e.Detail() + "\n")
	}
	return b.String()
}

func wantError(t *testing.T, got string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(got, p) {
			t.Errorf("diagnostics = %q, want it to contain %q", got, p)
		}
	}
}

var alice = Response{
	Id: "u1", Email: "alice@example.com", Name: "Alice", Status: "active", ExternalId: "6f1c0a36-1111-4c4e-9a59-0d2f3c1d9a11",
	ProfilePictureURL: "https://example.com/alice.png", DeviceIds: []string{"d2", "d1"},
	UserGroups: []UserGroup{{Id: "g1", Name: "Engineering"}},
}

func TestDataSourceMetadata(t *testing.T) {
	t.Parallel()
	var resp datasource.MetadataResponse
	NewDataSource().Metadata(context.Background(), datasource.MetadataRequest{ProviderTypeName: "prismabrowser"}, &resp)
	if resp.TypeName != "prismabrowser_user" {
		t.Errorf("TypeName = %q, want prismabrowser_user", resp.TypeName)
	}
}

func TestDataSourceConfigure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("takes the provider client", func(t *testing.T) {
		t.Parallel()
		c := client.New("http://example.invalid", "token", "")
		d := &DataSource{}
		var resp datasource.ConfigureResponse
		d.Configure(ctx, datasource.ConfigureRequest{ProviderData: c}, &resp)
		if resp.Diagnostics.HasError() || d.client.http != c {
			t.Errorf("client = %p, diagnostics = %q, want the provider client and no error", d.client.http, errorText(resp.Diagnostics))
		}
	})

	t.Run("rejects provider data of the wrong type", func(t *testing.T) {
		t.Parallel()
		d := &DataSource{}
		var resp datasource.ConfigureResponse
		d.Configure(ctx, datasource.ConfigureRequest{ProviderData: 42}, &resp)
		wantError(t, errorText(resp.Diagnostics), "Unexpected Configure Type", "int")
	})
}

func TestDataSourceSchema(t *testing.T) {
	t.Parallel()

	var resp datasource.SchemaResponse
	(&DataSource{}).Schema(context.Background(), datasource.SchemaRequest{}, &resp)
	attrs := resp.Schema.Attributes

	for _, name := range []string{"id", "email"} {
		if a := attrs[name]; a == nil || !a.IsOptional() || !a.IsComputed() {
			t.Errorf("%s must be Optional and Computed: either one is the lookup key and the other is read back", name)
		}
	}
	for _, name := range []string{"name", "status", "external_id", "profile_picture_url", "device_ids", "user_groups"} {
		if a := attrs[name]; a == nil || !a.IsComputed() || a.IsOptional() || a.IsRequired() {
			t.Errorf("%s must be Computed only: the server owns it", name)
		}
	}
	if _, ok := attrs["device_ids"].(schema.SetAttribute); !ok {
		t.Errorf("device_ids is %T, want a set: the API promises no order", attrs["device_ids"])
	}
	if _, ok := attrs["user_groups"].(schema.SetNestedAttribute); !ok {
		t.Errorf("user_groups is %T, want a set: the API promises no order", attrs["user_groups"])
	}
	for _, name := range []string{"deleted_time", "first_seen", "last_seen", "provider"} {
		if _, ok := attrs[name]; ok {
			t.Errorf("%s is in the schema: it must stay in generator_config.yml ignores", name)
		}
	}
}

func TestDataSourceConfigValidatorsWantExactlyOneKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for name, tc := range map[string]struct {
		id, email types.String
		errors    int
	}{
		"id only":       {types.StringValue("u1"), types.StringNull(), 0},
		"email only":    {types.StringNull(), types.StringValue("alice@example.com"), 0},
		"unknown email": {types.StringNull(), types.StringUnknown(), 0},
		"both":          {types.StringValue("u1"), types.StringValue("alice@example.com"), 1},
		"neither":       {types.StringNull(), types.StringNull(), 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := dataSourceConfig(t, tc.id, tc.email)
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

func TestDataSourceStateFromAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	got := DataSourceStateFromAPI(ctx, alice, &diags)
	if diags.HasError() {
		t.Fatalf("diagnostics: %v", diags)
	}

	for field, pair := range map[string][2]types.String{
		"id":                  {got.Id, types.StringValue("u1")},
		"email":               {got.Email, types.StringValue("alice@example.com")},
		"name":                {got.Name, types.StringValue("Alice")},
		"status":              {got.Status, types.StringValue("active")},
		"external_id":         {got.ExternalId, types.StringValue("6f1c0a36-1111-4c4e-9a59-0d2f3c1d9a11")},
		"profile_picture_url": {got.ProfilePictureUrl, types.StringValue("https://example.com/alice.png")},
	} {
		if !pair[0].Equal(pair[1]) {
			t.Errorf("%s = %s, want %s", field, pair[0], pair[1])
		}
	}
	if want := types.SetValueMust(types.StringType, []attr.Value{types.StringValue("d1"), types.StringValue("d2")}); !got.DeviceIds.Equal(want) {
		t.Errorf("device_ids = %s, want %s in any order", got.DeviceIds, want)
	}
	group := types.ObjectValueMust(userGroupType.AttrTypes, map[string]attr.Value{"id": types.StringValue("g1"), "name": types.StringValue("Engineering")})
	if want := types.SetValueMust(userGroupType, []attr.Value{group}); !got.UserGroups.Equal(want) {
		t.Errorf("user_groups = %s, want %s", got.UserGroups, want)
	}

	t.Run("missing arrays read as empty sets, not null", func(t *testing.T) {
		t.Parallel()
		var diags diag.Diagnostics
		got := DataSourceStateFromAPI(ctx, Response{Id: "u2"}, &diags)
		if got.DeviceIds.IsNull() || len(got.DeviceIds.Elements()) != 0 || got.UserGroups.IsNull() || len(got.UserGroups.Elements()) != 0 {
			t.Errorf("device_ids, user_groups = %s, %s, want two empty sets", got.DeviceIds, got.UserGroups)
		}
	})
}

func TestDataSourceRead(t *testing.T) {
	t.Parallel()

	t.Run("by id", func(t *testing.T) {
		t.Parallel()
		srv, d := newUserServer(t)
		srv.seed(alice)

		resp, got := readDataSource(t, d, byID(t, "u1"))

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got.Email.ValueString() != "alice@example.com" {
			t.Errorf("email = %s, want alice@example.com", got.Email)
		}
		wantPaths(t, srv, "GET /v1/users/u1")
	})

	t.Run("an unknown id is an error that names it", func(t *testing.T) {
		t.Parallel()
		srv, d := newUserServer(t)

		resp, _ := readDataSource(t, d, byID(t, "missing"))

		wantError(t, errorText(resp.Diagnostics), "User not found", `"missing"`)
		wantPaths(t, srv, "GET /v1/users/missing")
	})

	t.Run("by email", func(t *testing.T) {
		t.Parallel()
		srv, d := newUserServer(t)
		srv.seed(alice)
		srv.seed(Response{Id: "u2", Email: "bob@example.com"})

		resp, got := readDataSource(t, d, byEmail(t, "alice@example.com"))

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got.Id.ValueString() != "u1" || got.Name.ValueString() != "Alice" {
			t.Errorf("id, name = %s, %s, want u1, Alice", got.Id, got.Name)
		}
		wantPaths(t, srv, "GET /v1/users", "GET /v1/users/u1")
		if q := srv.queries[0]; q.Get("user.email") != "alice@example.com" || q.Has("configurationVersion") {
			t.Errorf("list query = %v, want user.email and no configurationVersion, which the users endpoint rejects", q)
		}
	})

	t.Run("pages until the last one, so a match on a later page is found", func(t *testing.T) {
		t.Parallel()
		srv, d := newUserServer(t)
		srv.listLimit = 1
		srv.seed(Response{Id: "u1", Email: "shared@example.com", Provider: "scm"})
		srv.seed(Response{Id: "u2", Email: "shared@example.com", Provider: "cie"})

		resp, _ := readDataSource(t, d, byEmail(t, "shared@example.com"))

		wantError(t, errorText(resp.Diagnostics), "Several Users match", "u1 (scm), u2 (cie)")
		wantPaths(t, srv, "GET /v1/users", "GET /v1/users")
		if c := srv.queries[1].Get("cursor"); c != "u1" {
			t.Errorf("second page cursor = %q, want u1, the last id of the first page", c)
		}
		for i, q := range srv.queries {
			if got := q.Get("includeTotalCount"); got != "false" {
				t.Errorf("list page %d includeTotalCount = %q, want false: the lookup never reads the count", i, got)
			}
		}
	})

	t.Run("no match is an error that names the email", func(t *testing.T) {
		t.Parallel()
		srv, d := newUserServer(t)
		srv.seed(alice)
		srv.deleted["u1"] = true

		resp, _ := readDataSource(t, d, byEmail(t, "alice@example.com"))

		wantError(t, errorText(resp.Diagnostics), "User not found", `email "alice@example.com"`)
		wantPaths(t, srv, "GET /v1/users")
	})

	t.Run("a failed list is reported as a failed listing", func(t *testing.T) {
		t.Parallel()
		srv, d := newUserServer(t)
		srv.fail = http.StatusInternalServerError

		resp, _ := readDataSource(t, d, byEmail(t, "alice@example.com"))

		wantError(t, errorText(resp.Diagnostics), "Listing User failed", "500")
	})

	t.Run("a page that says there is more but has no cursor is an error, not a partial list", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"data":[{"id":"u1","email":"alice@example.com"}],"pageInfo":{"hasNextPage":true}}`)
		}))
		t.Cleanup(srv.Close)
		d := &DataSource{client: NewAPI(client.New(srv.URL, "token", ""))}

		resp, _ := readDataSource(t, d, byEmail(t, "alice@example.com"))

		wantError(t, errorText(resp.Diagnostics), "Listing User failed", "no cursor")
	})
}

// A row created or deleted while paging shifts the cursor window, so the same
// user can come back on two pages; it is still one match.
func TestUsersByEmailCountsARowRepeatedAcrossPagesOnce(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") == "" {
			fmt.Fprint(w, `{"data":[{"id":"u1","email":"alice@example.com"}],"pageInfo":{"hasNextPage":true,"cursor":"c2"}}`)
			return
		}
		fmt.Fprint(w, `{"data":[{"id":"u1","email":"alice@example.com"}],"pageInfo":{"hasNextPage":false,"cursor":null}}`)
	}))
	t.Cleanup(srv.Close)

	users, err := NewAPI(client.New(srv.URL, "token", "")).UsersByEmail(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatalf("UsersByEmail: %v", err)
	}
	if len(users) != 1 || users[0].Id != "u1" {
		t.Errorf("users = %+v, want only u1", users)
	}
}
