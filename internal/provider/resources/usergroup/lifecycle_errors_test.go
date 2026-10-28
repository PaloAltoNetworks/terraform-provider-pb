// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_user_group"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

type reply struct {
	status int
	body   string
}

const groupJSON = `{"id":"g1","name":"team","provider":"local","createdAt":"2026-01-01T00:00:00Z","lastUpdated":"2026-01-01T00:00:00Z"}`

// scriptedServer answers each "METHOD /path" with a fixed reply, answers 404 to
// anything else, and records every request so tests can assert which calls ran.
type scriptedServer struct {
	mu    sync.Mutex
	calls []string
}

func (s *scriptedServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func newScripted(t *testing.T, routes map[string]reply) (*scriptedServer, API) {
	t.Helper()

	s := &scriptedServer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Method + " " + r.URL.Path
		s.mu.Lock()
		s.calls = append(s.calls, key)
		s.mu.Unlock()

		rep, ok := routes[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(rep.status)
		_, _ = w.Write([]byte(rep.body))
	}))
	t.Cleanup(srv.Close)

	return s, NewAPI(client.New(srv.URL, "token"))
}

func wantCalls(t *testing.T, s *scriptedServer, want ...string) {
	t.Helper()
	if got := s.seen(); !slices.Equal(got, want) {
		t.Errorf("calls = %v, want %v", got, want)
	}
}

func wantError(t *testing.T, got string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(got, p) {
			t.Errorf("diagnostics = %q, want it to contain %q", got, p)
		}
	}
}

func foreignConfig(t *testing.T) tfsdk.Config {
	t.Helper()

	sch := dsgen.UserGroupDataSourceSchema(context.Background())
	st := tfsdk.State{Schema: sch, Raw: tftypes.NewValue(sch.Type().TerraformType(context.Background()), nil)}
	m := dsgen.UserGroupModel{
		Id: types.StringValue("g1"), Name: types.StringNull(),
		CreatedAt: types.StringNull(), LastUpdated: types.StringNull(),
	}
	if d := st.Set(context.Background(), &m); d.HasError() {
		t.Fatalf("building a config with a foreign schema: %v", d)
	}
	return tfsdk.Config{Schema: sch, Raw: st.Raw}
}

func foreignPlan(t *testing.T) tfsdk.Plan {
	t.Helper()
	return tfsdk.Plan(foreignConfig(t))
}

func foreignState(t *testing.T) tfsdk.State {
	t.Helper()
	return tfsdk.State(foreignConfig(t))
}

func TestConstructorsAndMetadata(t *testing.T) {
	t.Parallel()

	t.Run("resource", func(t *testing.T) {
		t.Parallel()
		if _, ok := NewResource().(*Resource); !ok {
			t.Errorf("NewResource() = %T, want *Resource", NewResource())
		}
		var resp resource.MetadataResponse
		NewResource().Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "pb"}, &resp)
		if resp.TypeName != "pb_user_group" {
			t.Errorf("TypeName = %q, want pb_user_group", resp.TypeName)
		}
	})
}

func TestConfigure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := client.New("http://example.invalid", "token")

	t.Run("resource takes the provider client", func(t *testing.T) {
		t.Parallel()
		r := &Resource{}
		var resp resource.ConfigureResponse
		r.Configure(ctx, resource.ConfigureRequest{ProviderData: c}, &resp)
		if resp.Diagnostics.HasError() || r.client.http != c {
			t.Errorf("client = %p, diagnostics = %q, want the provider client and no error", r.client.http, errorText(resp.Diagnostics))
		}
	})

	t.Run("resource ignores nil provider data", func(t *testing.T) {
		t.Parallel()
		r := &Resource{}
		var resp resource.ConfigureResponse
		r.Configure(ctx, resource.ConfigureRequest{}, &resp)
		if resp.Diagnostics.HasError() || r.client.http != nil {
			t.Errorf("client = %p, diagnostics = %q, want no client and no error before the provider is configured", r.client.http, errorText(resp.Diagnostics))
		}
	})

	t.Run("resource rejects provider data of the wrong type", func(t *testing.T) {
		t.Parallel()
		r := &Resource{}
		var resp resource.ConfigureResponse
		r.Configure(ctx, resource.ConfigureRequest{ProviderData: "not a client"}, &resp)
		wantError(t, errorText(resp.Diagnostics), "Unexpected Configure Type", "string")
		if r.client.http != nil {
			t.Error("client was set from provider data of the wrong type")
		}
	})
}

func TestResourceCreateErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("a failed read-back says the group exists and how to import it", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"POST /v1/user-groups":           {http.StatusCreated, `{"id":"g7"}`},
			"GET /v1/user-groups/g7":         {http.StatusOK, strings.Replace(groupJSON, "g1", "g7", 1)},
			"GET /v1/user-groups/g7/members": {http.StatusInternalServerError, `boom`},
		})
		r := &Resource{client: api}

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, model("", "team", []string{"u1"}))}, &resp)

		wantError(t, errorText(resp.Diagnostics), "Created User Group but could not read it back", "g7", "terraform import")
		wantCalls(t, srv, "POST /v1/user-groups", "GET /v1/user-groups/g7", "GET /v1/user-groups/g7/members")
		if !resp.State.Raw.IsNull() {
			t.Error("state was set, want it empty so the orphan is imported rather than re-created")
		}
	})

	t.Run("a create response without an id is an error and nothing is read", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"POST /v1/user-groups": {http.StatusCreated, `{}`},
		})
		r := &Resource{client: api}

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, model("", "team", nil))}, &resp)

		wantError(t, errorText(resp.Diagnostics), "Creating User Group failed", "returned no id")
		wantCalls(t, srv, "POST /v1/user-groups")
		if !resp.State.Raw.IsNull() {
			t.Error("state was set for a create that returned no id")
		}
	})

	t.Run("a create response that is not JSON is an error", func(t *testing.T) {
		t.Parallel()
		_, api := newScripted(t, map[string]reply{
			"POST /v1/user-groups": {http.StatusCreated, `not json`},
		})
		r := &Resource{client: api}

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, model("", "team", nil))}, &resp)

		wantError(t, errorText(resp.Diagnostics), "Creating User Group failed")
	})

	t.Run("a plan that does not match the schema stops before any request", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, nil)
		r := &Resource{client: api}

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: foreignPlan(t)}, &resp)

		if !resp.Diagnostics.HasError() {
			t.Error("Create returned no error for an undecodable plan")
		}
		wantCalls(t, srv)
	})
}

func TestResourceReadErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("a failing member list is an error and keeps the state", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"GET /v1/user-groups/g1":         {http.StatusOK, groupJSON},
			"GET /v1/user-groups/g1/members": {http.StatusInternalServerError, `boom`},
		})
		r := &Resource{client: api}

		resp := resource.ReadResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Read(ctx, resource.ReadRequest{State: stateOf(t, model("g1", "team", []string{"u1"}))}, &resp)

		wantError(t, errorText(resp.Diagnostics), "Reading User Group failed", "g1")
		wantCalls(t, srv, "GET /v1/user-groups/g1", "GET /v1/user-groups/g1/members")
		if resp.State.Raw.IsNull() {
			t.Error("state was removed on a transient error, want it kept")
		}
	})

	t.Run("a member list that answers 404 is an error, not a deleted group", func(t *testing.T) {
		t.Parallel()
		_, api := newScripted(t, map[string]reply{
			"GET /v1/user-groups/g1": {http.StatusOK, groupJSON},
		})
		r := &Resource{client: api}

		resp := resource.ReadResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Read(ctx, resource.ReadRequest{State: stateOf(t, model("g1", "team", []string{"u1"}))}, &resp)

		wantError(t, errorText(resp.Diagnostics), "Reading User Group failed", "listing members")
		if resp.State.Raw.IsNull() {
			t.Error("state was removed for a 404 on the member list, want it kept")
		}
	})

	t.Run("a state that does not match the schema stops before any request", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, nil)
		r := &Resource{client: api}

		resp := resource.ReadResponse{State: emptyState(t)}
		r.Read(ctx, resource.ReadRequest{State: foreignState(t)}, &resp)

		if !resp.Diagnostics.HasError() {
			t.Error("Read returned no error for an undecodable state")
		}
		wantCalls(t, srv)
	})
}

func TestResourceUpdateErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	updateReq := func(t *testing.T) resource.UpdateRequest {
		t.Helper()
		return resource.UpdateRequest{
			Plan:  planOf(t, model("", "team", []string{"u2"})),
			State: stateOf(t, model("g1", "team", []string{"u1"})),
		}
	}

	t.Run("a failed PUT is reported with the id and nothing is read", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"PUT /v1/user-groups/g1": {http.StatusInternalServerError, `boom`},
		})
		r := &Resource{client: api}

		resp := resource.UpdateResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Update(ctx, updateReq(t), &resp)

		wantError(t, errorText(resp.Diagnostics), "Updating User Group failed", "g1")
		wantCalls(t, srv, "PUT /v1/user-groups/g1")
		if ids := memberList(t, modelOf(t, resp.State).UserIds); !slices.Equal(ids, []string{"u1"}) {
			t.Errorf("state user_ids = %v, want the prior [u1]", ids)
		}
	})

	t.Run("a failed read after the PUT says the write landed and state is stale", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"PUT /v1/user-groups/g1": {http.StatusOK, `{}`},
			"GET /v1/user-groups/g1": {http.StatusInternalServerError, `boom`},
		})
		r := &Resource{client: api}

		resp := resource.UpdateResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Update(ctx, updateReq(t), &resp)

		wantError(t, errorText(resp.Diagnostics), "Updated User Group but could not read it back", "g1", "terraform refresh")
		wantCalls(t, srv, "PUT /v1/user-groups/g1", "GET /v1/user-groups/g1")
		if ids := memberList(t, modelOf(t, resp.State).UserIds); !slices.Equal(ids, []string{"u1"}) {
			t.Errorf("state user_ids = %v, want the prior [u1]", ids)
		}
	})

	t.Run("a plan that does not match the schema stops before any request", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, nil)
		r := &Resource{client: api}

		resp := resource.UpdateResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Update(ctx, resource.UpdateRequest{Plan: foreignPlan(t), State: stateOf(t, model("g1", "team", []string{"u1"}))}, &resp)

		if !resp.Diagnostics.HasError() {
			t.Error("Update returned no error for an undecodable plan")
		}
		wantCalls(t, srv)
	})
}

func TestResourceDeleteErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("a failed DELETE is reported with the id", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"DELETE /v1/user-groups/g1": {http.StatusInternalServerError, `boom`},
		})
		r := &Resource{client: api}

		resp := resource.DeleteResponse{State: stateOf(t, model("g1", "team", nil))}
		r.Delete(ctx, resource.DeleteRequest{State: stateOf(t, model("g1", "team", nil))}, &resp)

		wantError(t, errorText(resp.Diagnostics), "Deleting User Group failed", "g1")
		wantCalls(t, srv, "DELETE /v1/user-groups/g1")
	})

	t.Run("a DELETE that answers 404 is success", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, map[string]reply{
			"DELETE /v1/user-groups/g1": {http.StatusNotFound, ``},
		})
		r := &Resource{client: api}

		resp := resource.DeleteResponse{State: stateOf(t, model("g1", "team", nil))}
		r.Delete(ctx, resource.DeleteRequest{State: stateOf(t, model("g1", "team", nil))}, &resp)

		if resp.Diagnostics.HasError() {
			t.Errorf("Delete: %s", errorText(resp.Diagnostics))
		}
		wantCalls(t, srv, "DELETE /v1/user-groups/g1")
	})

	t.Run("a state that does not match the schema stops before any request", func(t *testing.T) {
		t.Parallel()
		srv, api := newScripted(t, nil)
		r := &Resource{client: api}

		resp := resource.DeleteResponse{State: emptyState(t)}
		r.Delete(ctx, resource.DeleteRequest{State: foreignState(t)}, &resp)

		if !resp.Diagnostics.HasError() {
			t.Error("Delete returned no error for an undecodable state")
		}
		wantCalls(t, srv)
	})
}
