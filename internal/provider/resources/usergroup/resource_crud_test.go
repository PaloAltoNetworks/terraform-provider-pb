// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_user_group"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

type fakeGroup struct {
	name    string
	members []string
}

// groupServer is an in-memory user-group API that enforces the rules found on
// staging: duplicate names, unknown users and a PUT with neither name nor users are all 400s. It records the requests so tests can assert what was sent.
type groupServer struct {
	mu     sync.Mutex
	groups map[string]*fakeGroup
	valid  map[string]bool
	nextID int

	creates  []Body
	puts     []UpdateBody
	deletes  []string
	userGets int
	lists    []url.Values

	// listLimit caps a list page below the limit the client asks for, so a test can make it page.
	listLimit int
}

func newGroupServer(t *testing.T, validUsers ...string) (*groupServer, *Resource) {
	t.Helper()

	s := &groupServer{groups: map[string]*fakeGroup{}, valid: map[string]bool{}}
	for _, u := range validUsers {
		s.valid[u] = true
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/user-groups", s.collection)
	mux.HandleFunc("/v1/user-groups/", s.item)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return s, &Resource{client: NewAPI(client.New(srv.URL, "token", ""))}
}

func (s *groupServer) seed(id, name string, members ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.groups[id] = &fakeGroup{name: name, members: slices.Clone(members)}
}

func (s *groupServer) reject(w http.ResponseWriter, msg string) {
	w.WriteHeader(http.StatusBadRequest)
	fmt.Fprintf(w, `{"message":%q}`, msg)
}

func (s *groupServer) collection(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if r.Method == http.MethodGet {
		s.list(w, r)
		return
	}

	var b Body
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&b) != nil {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	s.creates = append(s.creates, b)

	for _, g := range s.groups {
		if g.name == b.Name {
			s.reject(w, "failed to create local group")
			return
		}
	}
	for _, u := range b.UserIds {
		if !s.valid[u] {
			s.reject(w, "failed to findExistentUsers")
			return
		}
	}

	s.nextID++
	id := fmt.Sprintf("g%d", s.nextID)
	s.groups[id] = &fakeGroup{name: b.Name, members: slices.Clone(b.UserIds)}
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, `{"id":%q}`, id)
}

// list serves GET /v1/user-groups like the server: no name filter, and a page ends at the cursor of its last id.
func (s *groupServer) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.lists = append(s.lists, q)

	limit, _ := strconv.Atoi(q.Get("limit"))
	if s.listLimit > 0 && s.listLimit < limit {
		limit = s.listLimit
	}

	ids := make([]string, 0, len(s.groups))
	for id := range s.groups {
		if id > q.Get("cursor") {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	hasNext := len(ids) > limit
	if hasNext {
		ids = ids[:limit]
	}

	rows := []listedGroup{}
	cursor := ""
	for _, id := range ids {
		rows = append(rows, listedGroup{Id: id, Name: s.groups[id].name})
		cursor = id
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": rows, "pageInfo": map[string]any{"hasNextPage": hasNext, "cursor": cursor}, "metadata": map[string]any{}})
}

func (s *groupServer) item(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/user-groups/")
	if id, ok := strings.CutSuffix(rest, "/members"); ok {
		s.members(w, r, id)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	id := rest
	g, ok := s.groups[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	switch r.Method {
	case http.MethodGet:
		fmt.Fprintf(w, `{"id":%q,"name":%q,"provider":"local","createdAt":"2026-01-01T00:00:00Z","lastUpdated":"2026-01-01T00:00:00Z"}`, id, g.name)
	case http.MethodPut:
		var b UpdateBody
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.puts = append(s.puts, b)
		if b.Empty() {
			s.reject(w, "name or users must be specified")
			return
		}
		if b.Name != nil {
			for otherID, other := range s.groups {
				if otherID != id && other.name == *b.Name {
					s.reject(w, "group already exist")
					return
				}
			}
		}
		members := slices.Clone(g.members)
		for _, c := range b.Users {
			if c.Action == ActionAdd && !s.valid[c.UserId] {
				s.reject(w, "failed to findExistentUsers")
				return
			}
			if c.Action == ActionAdd && !slices.Contains(members, c.UserId) {
				members = append(members, c.UserId)
			}
		}
		for _, c := range b.Users {
			if c.Action == ActionRemove {
				members = slices.DeleteFunc(members, func(m string) bool { return m == c.UserId })
			}
		}
		g.members = members
		if b.Name != nil {
			g.name = *b.Name
		}
		fmt.Fprint(w, `{}`)
	case http.MethodDelete:
		s.deletes = append(s.deletes, id)
		delete(s.groups, id)
		w.WriteHeader(http.StatusNoContent)
	}
}

// members answers the preview members operation, which refuses a request that
// does not opt in with the header.
func (s *groupServer) members(w http.ResponseWriter, r *http.Request, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.userGets++

	if r.Header.Get("x-prisma-browser-preview") != "user-group-members" {
		s.reject(w, "preview operations require x-prisma-browser-preview")
		return
	}
	g, ok := s.groups[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	fmt.Fprint(w, usersPage("", g.members...))
}

func resourceSchema(t *testing.T) resource.SchemaResponse {
	t.Helper()
	var resp resource.SchemaResponse
	(&Resource{}).Schema(context.Background(), resource.SchemaRequest{}, &resp)
	return resp
}

func model(id, name string, ids []string) gen.UserGroupModel {
	m := gen.UserGroupModel{Id: types.StringValue(id), Name: types.StringValue(name), UserIds: types.SetNull(types.StringType)}
	if id == "" {
		m.Id = types.StringUnknown()
	}
	if ids != nil {
		m.UserIds = idSet(ids...)
	}
	return m
}

func nullObject(t *testing.T) tftypes.Value {
	t.Helper()
	return tftypes.NewValue(resourceSchema(t).Schema.Type().TerraformType(context.Background()), nil)
}

func planOf(t *testing.T, m gen.UserGroupModel) tfsdk.Plan {
	t.Helper()
	p := tfsdk.Plan{Schema: resourceSchema(t).Schema}
	p.Raw = nullObject(t)
	if d := p.Set(context.Background(), &m); d.HasError() {
		t.Fatalf("building plan: %v", d)
	}
	return p
}

func stateOf(t *testing.T, m gen.UserGroupModel) tfsdk.State {
	t.Helper()
	s := tfsdk.State{Schema: resourceSchema(t).Schema}
	s.Raw = nullObject(t)
	if d := s.Set(context.Background(), &m); d.HasError() {
		t.Fatalf("building state: %v", d)
	}
	return s
}

func emptyState(t *testing.T) tfsdk.State {
	t.Helper()
	s := tfsdk.State{Schema: resourceSchema(t).Schema}
	s.Raw = nullObject(t)
	return s
}

func modelOf(t *testing.T, s tfsdk.State) gen.UserGroupModel {
	t.Helper()
	var m gen.UserGroupModel
	if d := s.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("reading state: %v", d)
	}
	return m
}

func memberList(t *testing.T, set types.Set) []string {
	t.Helper()
	var ids []string
	if d := set.ElementsAs(context.Background(), &ids, false); d.HasError() {
		t.Fatalf("elements: %v", d)
	}
	slices.Sort(ids)
	return ids
}

func errorText(d diag.Diagnostics) string {
	var parts []string
	for _, e := range d.Errors() {
		parts = append(parts, e.Summary()+": "+e.Detail())
	}
	return strings.Join(parts, "\n")
}

func TestResourceCreate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("sends members and writes the read-back to state", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t, "u1", "u2")

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, model("", "team", []string{"u2", "u1"}))}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Create: %s", errorText(resp.Diagnostics))
		}
		if len(srv.creates) != 1 || !slices.Equal(slices.Sorted(slices.Values(srv.creates[0].UserIds)), []string{"u1", "u2"}) {
			t.Errorf("create bodies = %+v, want one with userIds [u1 u2] in any order", srv.creates)
		}
		got := modelOf(t, resp.State)
		if got.Id.ValueString() != "g1" || got.Name.ValueString() != "team" {
			t.Errorf("state id/name = %q/%q, want g1/team", got.Id.ValueString(), got.Name.ValueString())
		}
		if ids := memberList(t, got.UserIds); !slices.Equal(slices.Sorted(slices.Values(ids)), []string{"u1", "u2"}) {
			t.Errorf("state user_ids = %v, want [u1 u2]", ids)
		}
	})

	t.Run("an omitted user_ids creates an empty group and reads back as an empty set", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, model("", "empty", nil))}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Create: %s", errorText(resp.Diagnostics))
		}
		if len(srv.creates) != 1 || srv.creates[0].UserIds == nil || len(srv.creates[0].UserIds) != 0 {
			t.Errorf("create bodies = %+v, want userIds sent as []", srv.creates)
		}
		if got := modelOf(t, resp.State); got.UserIds.IsNull() || len(got.UserIds.Elements()) != 0 {
			t.Errorf("state user_ids = %v, want an empty set", got.UserIds)
		}
	})

	t.Run("a duplicate name fails with the API message", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g9", "taken")

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, model("", "taken", nil))}, &resp)

		if !strings.Contains(errorText(resp.Diagnostics), "name") || !strings.Contains(errorText(resp.Diagnostics), "already") {
			t.Errorf("diagnostics = %q, want a message that names the duplicate name", errorText(resp.Diagnostics))
		}
	})

	t.Run("an unknown user id fails with a message that says so", func(t *testing.T) {
		t.Parallel()
		_, r := newGroupServer(t, "u1")

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, model("", "team", []string{"nope"}))}, &resp)

		if !strings.Contains(errorText(resp.Diagnostics), "user_ids") {
			t.Errorf("diagnostics = %q, want a message that names user_ids", errorText(resp.Diagnostics))
		}
	})
}

func TestResourceRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("a member changed outside Terraform shows as drift", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g1", "team", "u1", "u3")

		resp := resource.ReadResponse{State: stateOf(t, model("g1", "team", []string{"u1", "u2"}))}
		r.Read(ctx, resource.ReadRequest{State: stateOf(t, model("g1", "team", []string{"u1", "u2"}))}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if ids := memberList(t, modelOf(t, resp.State).UserIds); !slices.Equal(ids, []string{"u1", "u3"}) {
			t.Errorf("state user_ids = %v, want the server's [u1 u3]", ids)
		}
	})

	t.Run("a deleted group drops out of state", func(t *testing.T) {
		t.Parallel()
		_, r := newGroupServer(t)

		resp := resource.ReadResponse{State: stateOf(t, model("gone", "team", nil))}
		r.Read(ctx, resource.ReadRequest{State: stateOf(t, model("gone", "team", nil))}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if !resp.State.Raw.IsNull() {
			t.Error("state still set, want it removed so the next plan recreates the group")
		}
	})
}

func importThenRead(t *testing.T, r *Resource, id string) resource.ReadResponse {
	t.Helper()
	ctx := context.Background()

	imp := resource.ImportStateResponse{State: emptyState(t)}
	r.ImportState(ctx, resource.ImportStateRequest{ID: id}, &imp)
	if imp.Diagnostics.HasError() {
		t.Fatalf("ImportState: %s", errorText(imp.Diagnostics))
	}

	resp := resource.ReadResponse{State: imp.State}
	r.Read(ctx, resource.ReadRequest{State: imp.State}, &resp)
	return resp
}

func TestResourceImport(t *testing.T) {
	t.Parallel()

	t.Run("a group with members imports with id, name and members", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g1", "team", "u2", "u1")

		resp := importThenRead(t, r, "g1")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		got := modelOf(t, resp.State)
		if got.Id.ValueString() != "g1" || got.Name.ValueString() != "team" {
			t.Errorf("state id/name = %q/%q, want g1/team", got.Id.ValueString(), got.Name.ValueString())
		}
		if ids := memberList(t, got.UserIds); !slices.Equal(ids, []string{"u1", "u2"}) {
			t.Errorf("state user_ids = %v, want [u1 u2]", ids)
		}
	})

	t.Run("an empty group imports with user_ids as an empty set, not null", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g1", "empty")

		resp := importThenRead(t, r, "g1")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		got := modelOf(t, resp.State)
		if got.Name.ValueString() != "empty" {
			t.Errorf("state name = %q, want empty", got.Name.ValueString())
		}
		if got.UserIds.IsNull() || len(got.UserIds.Elements()) != 0 {
			t.Errorf("state user_ids = %v, want an empty set", got.UserIds)
		}
	})

	t.Run("an id the server does not know removes the state without an error", func(t *testing.T) {
		t.Parallel()
		_, r := newGroupServer(t)

		resp := importThenRead(t, r, "nope")

		if resp.Diagnostics.HasError() {
			t.Errorf("Read: %s", errorText(resp.Diagnostics))
		}
		if !resp.State.Raw.IsNull() {
			t.Error("state still set, want it removed so Terraform reports the object does not exist")
		}
	})

	t.Run("a server error is reported as an error", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(srv.Close)
		r := &Resource{client: NewAPI(client.New(srv.URL, "token", ""))}

		resp := importThenRead(t, r, "g1")

		if !resp.Diagnostics.HasError() {
			t.Fatal("Read returned no error for a 500")
		}
		if !strings.Contains(errorText(resp.Diagnostics), "g1") {
			t.Errorf("diagnostics = %q, want a message that names the id", errorText(resp.Diagnostics))
		}
	})
}

func TestResourceUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("sends adds then removes and keeps the id", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t, "u1", "u2", "u3")
		srv.seed("g1", "team", "u1", "u2")

		resp := resource.UpdateResponse{State: stateOf(t, model("g1", "team", []string{"u1", "u2"}))}
		r.Update(ctx, resource.UpdateRequest{
			Plan:  planOf(t, model("", "team", []string{"u2", "u3"})),
			State: stateOf(t, model("g1", "team", []string{"u1", "u2"})),
		}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Update: %s", errorText(resp.Diagnostics))
		}
		want := []MemberChange{{UserId: "u3", Action: ActionAdd}, {UserId: "u1", Action: ActionRemove}}
		if len(srv.puts) != 1 || !slices.Equal(srv.puts[0].Users, want) {
			t.Errorf("PUT bodies = %+v, want one with %v", srv.puts, want)
		}
		got := modelOf(t, resp.State)
		if got.Id.ValueString() != "g1" {
			t.Errorf("id = %q, want g1 kept from prior state", got.Id.ValueString())
		}
		if ids := memberList(t, got.UserIds); !slices.Equal(ids, []string{"u2", "u3"}) {
			t.Errorf("state user_ids = %v, want [u2 u3]", ids)
		}
	})

	t.Run("no member change makes no PUT", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g1", "team", "u1")

		resp := resource.UpdateResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Update(ctx, resource.UpdateRequest{
			Plan:  planOf(t, model("", "team", []string{"u1"})),
			State: stateOf(t, model("g1", "team", []string{"u1"})),
		}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Update: %s", errorText(resp.Diagnostics))
		}
		if len(srv.puts) != 0 {
			t.Errorf("PUT bodies = %+v, want none because an empty PUT is a 400", srv.puts)
		}
		if got := modelOf(t, resp.State); got.Id.ValueString() != "g1" {
			t.Errorf("id = %q, want g1", got.Id.ValueString())
		}
	})

	t.Run("swapping the sole member works in one request", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t, "u1", "u2")
		srv.seed("g1", "team", "u1")

		resp := resource.UpdateResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Update(ctx, resource.UpdateRequest{
			Plan:  planOf(t, model("", "team", []string{"u2"})),
			State: stateOf(t, model("g1", "team", []string{"u1"})),
		}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Update: %s", errorText(resp.Diagnostics))
		}
		if ids := memberList(t, modelOf(t, resp.State).UserIds); !slices.Equal(ids, []string{"u2"}) {
			t.Errorf("state user_ids = %v, want [u2]", ids)
		}
	})

	t.Run("a rename is sent as name only and keeps the id and members", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t, "u1")
		srv.seed("g1", "team", "u1")

		resp := resource.UpdateResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Update(ctx, resource.UpdateRequest{
			Plan:  planOf(t, model("", "renamed", []string{"u1"})),
			State: stateOf(t, model("g1", "team", []string{"u1"})),
		}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Update: %s", errorText(resp.Diagnostics))
		}
		name := "renamed"
		if want := []UpdateBody{{Name: &name}}; !reflect.DeepEqual(srv.puts, want) {
			t.Errorf("PUT bodies = %+v, want %+v", srv.puts, want)
		}
		got := modelOf(t, resp.State)
		if got.Id.ValueString() != "g1" || got.Name.ValueString() != "renamed" {
			t.Errorf("state id/name = %q/%q, want g1/renamed", got.Id.ValueString(), got.Name.ValueString())
		}
		if ids := memberList(t, got.UserIds); !slices.Equal(ids, []string{"u1"}) {
			t.Errorf("state user_ids = %v, want [u1]", ids)
		}
	})

	t.Run("removing every member empties the group", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t, "u1")
		srv.seed("g1", "team", "u1")

		resp := resource.UpdateResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Update(ctx, resource.UpdateRequest{
			Plan:  planOf(t, model("", "team", []string{})),
			State: stateOf(t, model("g1", "team", []string{"u1"})),
		}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Update: %s", errorText(resp.Diagnostics))
		}
		want := []UpdateBody{{Users: []MemberChange{{UserId: "u1", Action: ActionRemove}}}}
		if !reflect.DeepEqual(srv.puts, want) {
			t.Errorf("PUT bodies = %+v, want %+v", srv.puts, want)
		}
		if ids := memberList(t, modelOf(t, resp.State).UserIds); len(ids) != 0 {
			t.Errorf("state user_ids = %v, want none", ids)
		}
	})

	t.Run("an API rejection is reported and state is untouched", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t, "u1")
		srv.seed("g1", "team", "u1")

		resp := resource.UpdateResponse{State: stateOf(t, model("g1", "team", []string{"u1"}))}
		r.Update(ctx, resource.UpdateRequest{
			Plan:  planOf(t, model("", "team", []string{"ghost"})),
			State: stateOf(t, model("g1", "team", []string{"u1"})),
		}, &resp)

		if !resp.Diagnostics.HasError() {
			t.Fatal("Update returned no error for a user that does not exist")
		}
		if ids := memberList(t, modelOf(t, resp.State).UserIds); !slices.Equal(ids, []string{"u1"}) {
			t.Errorf("state user_ids = %v, want the prior [u1]", ids)
		}
	})
}

func TestResourceDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("deletes the group", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("g1", "team")

		resp := resource.DeleteResponse{State: stateOf(t, model("g1", "team", nil))}
		r.Delete(ctx, resource.DeleteRequest{State: stateOf(t, model("g1", "team", nil))}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Delete: %s", errorText(resp.Diagnostics))
		}
		if !slices.Equal(srv.deletes, []string{"g1"}) {
			t.Errorf("deletes = %v, want [g1]", srv.deletes)
		}
	})

	t.Run("a group that is already gone is not an error", func(t *testing.T) {
		t.Parallel()
		_, r := newGroupServer(t)

		resp := resource.DeleteResponse{State: stateOf(t, model("gone", "team", nil))}
		r.Delete(ctx, resource.DeleteRequest{State: stateOf(t, model("gone", "team", nil))}, &resp)

		if resp.Diagnostics.HasError() {
			t.Errorf("Delete: %s", errorText(resp.Diagnostics))
		}
	})
}
