// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_device_group"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

// groupServer is an in-memory device-group API with the staging behaviour the lifecycle depends on: a duplicate name is a 409 on create and a bare 400 on update, PUT replaces the group, GET leaves out checks stored with enabled = false, and deleting a group in use is a bare 400.
type groupServer struct {
	mu      sync.Mutex
	groups  map[string]Body
	devices map[string][]string
	nextID  int

	creates []Body
	puts    map[string][]Body
	deletes []string
	paths   []string
	queries []url.Values

	// listLimit caps a list page below the limit the client asks for, so a test can make it page.
	listLimit int

	createReply string
	fail        map[string]int
	inUse       map[string]bool
}

func newGroupServer(t *testing.T) (*groupServer, *Resource) {
	t.Helper()
	s := &groupServer{groups: map[string]Body{}, devices: map[string][]string{}, puts: map[string][]Body{}, fail: map[string]int{}}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/device-groups", s.collection)
	mux.HandleFunc("/v1/device-groups/", s.item)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return s, &Resource{client: NewAPI(client.New(srv.URL, "token", ""))}
}

func (s *groupServer) seed(id string, b Body) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.groups[id] = b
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
		if strings.EqualFold(g.Name, b.Name) {
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"message":"group name already exists"}`)
			return
		}
	}

	s.nextID++
	id := fmt.Sprintf("dg%d", s.nextID)
	s.groups[id] = b
	w.WriteHeader(http.StatusCreated)
	if s.createReply != "" {
		fmt.Fprint(w, s.createReply)
		return
	}
	fmt.Fprintf(w, `{"id":%q}`, id)
}

// list serves GET /v1/device-groups like the server: deviceGroup.name matches substrings, case-sensitively, and a page ends at the cursor of its last id.
func (s *groupServer) list(w http.ResponseWriter, r *http.Request) {
	s.paths = append(s.paths, "GET /v1/device-groups")
	q := r.URL.Query()
	s.queries = append(s.queries, q)
	if code := s.fail[http.MethodGet]; code != 0 {
		w.WriteHeader(code)
		fmt.Fprint(w, `{"message":"An unexpected error occurred"}`)
		return
	}

	limit, _ := strconv.Atoi(q.Get("limit"))
	if s.listLimit > 0 && s.listLimit < limit {
		limit = s.listLimit
	}

	ids := make([]string, 0, len(s.groups))
	for id, g := range s.groups {
		if strings.Contains(g.Name, q.Get("deviceGroup.name")) && id > q.Get("cursor") {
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
		rows = append(rows, listedGroup{Id: id, Name: s.groups[id].Name})
		cursor = id
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": rows, "pageInfo": map[string]any{"hasNextPage": hasNext, "cursor": cursor}})
}

func (s *groupServer) item(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.paths = append(s.paths, r.Method+" "+r.URL.EscapedPath())
	if code := s.fail[r.Method]; code != 0 {
		w.WriteHeader(code)
		fmt.Fprint(w, `{"message":"An unexpected error occurred"}`)
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/v1/device-groups/")
	g, ok := s.groups[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	switch r.Method {
	case http.MethodGet:
		fmt.Fprint(w, getJSON(id, g, s.devices[id]))
	case http.MethodPut:
		var b Body
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.puts[id] = append(s.puts[id], b)
		for other, o := range s.groups {
			if strings.EqualFold(o.Name, b.Name) && (other != id || o.Name != b.Name) {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":{"code":"VALIDATION_ERROR","message":"failed to update device group"}}`)
				return
			}
		}
		s.groups[id] = b
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		if s.inUse[id] {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"code":"VALIDATION_ERROR","message":"failed to delete device group"}}`)
			return
		}
		s.deletes = append(s.deletes, id)
		delete(s.groups, id)
		w.WriteHeader(http.StatusNoContent)
	}
}

// getJSON renders a stored group the way GET does: attributes always present, and disabled checks left out.
func getJSON(id string, b Body, devices []string) string {
	checks := map[string]map[string]any{}
	if b.Attributes != nil {
		raw, _ := json.Marshal(b.Attributes)
		_ = json.Unmarshal(raw, &checks)
	}
	for name, c := range checks {
		if c["enabled"] == false {
			delete(checks, name)
		}
	}
	attrs, _ := json.Marshal(checks)
	if devices == nil {
		devices = []string{}
	}
	devs, _ := json.Marshal(devices)
	return fmt.Sprintf(`{"id":%q,"name":%q,"platform":%q,"createdBy":"a","updatedBy":"a","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","attributes":%s,"devices":%s}`,
		id, b.Name, b.Platform, attrs, devs)
}

func resourceSchema(t *testing.T) resource.SchemaResponse {
	t.Helper()
	var resp resource.SchemaResponse
	(&Resource{}).Schema(context.Background(), resource.SchemaRequest{}, &resp)
	return resp
}

func nullObject(t *testing.T) tftypes.Value {
	t.Helper()
	return tftypes.NewValue(resourceSchema(t).Schema.Type().TerraformType(context.Background()), nil)
}

func planOf(t *testing.T, m gen.DeviceGroupModel) tfsdk.Plan {
	t.Helper()
	p := tfsdk.Plan{Schema: resourceSchema(t).Schema, Raw: nullObject(t)}
	if d := p.Set(context.Background(), &m); d.HasError() {
		t.Fatalf("building plan: %v", d)
	}
	return p
}

func stateOf(t *testing.T, m gen.DeviceGroupModel) tfsdk.State {
	t.Helper()
	s := tfsdk.State{Schema: resourceSchema(t).Schema, Raw: nullObject(t)}
	if d := s.Set(context.Background(), &m); d.HasError() {
		t.Fatalf("building state: %v", d)
	}
	return s
}

func emptyState(t *testing.T) tfsdk.State {
	t.Helper()
	return tfsdk.State{Schema: resourceSchema(t).Schema, Raw: nullObject(t)}
}

func modelOf(t *testing.T, s tfsdk.State) gen.DeviceGroupModel {
	t.Helper()
	var m gen.DeviceGroupModel
	if d := s.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("reading state: %v", d)
	}
	return m
}

func group(id, name string, attributes gen.AttributesValue) gen.DeviceGroupModel {
	m := gen.DeviceGroupModel{Id: types.StringValue(id), Name: types.StringValue(name), Platform: types.StringValue("Desktop Browser"), Attributes: attributes}
	if id == "" {
		m.Id = types.StringUnknown()
	}
	return m
}

func errorText(d diag.Diagnostics) string {
	var parts []string
	for _, e := range d.Errors() {
		parts = append(parts, e.Summary()+": "+e.Detail())
	}
	return strings.Join(parts, "\n")
}

const screenLockAndDisabledFirewall = `{"screenLock":{"enabled":true,"negate":false},"firewall":{"enabled":false,"negate":false,"vendors":["Windows Defender Firewall"]}}`

func TestResourceCreate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("sends the plan and writes the read-back to state, keeping the disabled check", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		planned := plannedAttributes(t, screenLockAndDisabledFirewall)

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, group("", "laptops", planned))}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Create: %s", errorText(resp.Diagnostics))
		}
		if len(srv.creates) != 1 || srv.creates[0].Attributes == nil || srv.creates[0].Attributes.Firewall == nil {
			t.Fatalf("create bodies = %+v, want one carrying the disabled firewall", srv.creates)
		}
		got := modelOf(t, resp.State)
		if got.Id.ValueString() != "dg1" || got.Name.ValueString() != "laptops" {
			t.Errorf("state id/name = %q/%q, want dg1/laptops", got.Id.ValueString(), got.Name.ValueString())
		}
		assertAttributesEqual(t, got.Attributes, planned)
	})

	t.Run("a group without attributes keeps attributes null", func(t *testing.T) {
		t.Parallel()
		_, r := newGroupServer(t)

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, group("", "bare", gen.NewAttributesValueNull()))}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Create: %s", errorText(resp.Diagnostics))
		}
		if got := modelOf(t, resp.State); !got.Attributes.IsNull() {
			t.Errorf("state attributes = %v, want null", got.Attributes)
		}
	})

	t.Run("a duplicate name fails with the API message and no state", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg9", Body{Name: "Laptops", Platform: "Desktop Browser"})

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, group("", "laptops", gen.NewAttributesValueNull()))}, &resp)

		if !strings.Contains(errorText(resp.Diagnostics), "group name already exists") {
			t.Errorf("diagnostics = %q, want the API's duplicate-name message", errorText(resp.Diagnostics))
		}
		if !resp.State.Raw.IsNull() {
			t.Error("state set after a failed create")
		}
	})

	t.Run("a create that returns no id fails instead of reading the collection", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.createReply = `{}`

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, group("", "laptops", gen.NewAttributesValueNull()))}, &resp)

		if !strings.Contains(errorText(resp.Diagnostics), "no id") {
			t.Errorf("diagnostics = %q, want one saying the API returned no id", errorText(resp.Diagnostics))
		}
		if len(srv.paths) != 0 {
			t.Errorf("requests after create = %v, want none", srv.paths)
		}
	})

	t.Run("a failed read-back names the orphaned id", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.fail[http.MethodGet] = http.StatusInternalServerError

		resp := resource.CreateResponse{State: emptyState(t)}
		r.Create(ctx, resource.CreateRequest{Plan: planOf(t, group("", "laptops", gen.NewAttributesValueNull()))}, &resp)

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, `"dg1"`) || !strings.Contains(msg, "terraform import") {
			t.Errorf("diagnostics = %q, want the orphaned id and an import hint", msg)
		}
	})
}

func TestResourceRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("a change made outside Terraform shows as drift", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "renamed", Platform: "Desktop Browser", Attributes: decodeAttributes(t, `{"diskEncryption":{"enabled":true,"negate":false,"vendors":["BitLocker"]}}`)})
		prior := stateOf(t, group("dg1", "laptops", plannedAttributes(t, `{"screenLock":{"enabled":true,"negate":false}}`)))

		resp := resource.ReadResponse{State: prior}
		r.Read(ctx, resource.ReadRequest{State: prior}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		got := modelOf(t, resp.State)
		if got.Name.ValueString() != "renamed" {
			t.Errorf("state name = %q, want the server's renamed", got.Name.ValueString())
		}
		assertAttributesEqual(t, got.Attributes, plannedAttributes(t, `{"diskEncryption":{"enabled":true,"negate":false,"vendors":["BitLocker"]}}`))
	})

	t.Run("a disabled check in state survives the refresh", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser", Attributes: decodeAttributes(t, screenLockAndDisabledFirewall)})
		planned := plannedAttributes(t, screenLockAndDisabledFirewall)
		prior := stateOf(t, group("dg1", "laptops", planned))

		resp := resource.ReadResponse{State: prior}
		r.Read(ctx, resource.ReadRequest{State: prior}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		assertAttributesEqual(t, modelOf(t, resp.State).Attributes, planned)
	})

	t.Run("a deleted group drops out of state", func(t *testing.T) {
		t.Parallel()
		_, r := newGroupServer(t)
		prior := stateOf(t, group("gone", "laptops", gen.NewAttributesValueNull()))

		resp := resource.ReadResponse{State: prior}
		r.Read(ctx, resource.ReadRequest{State: prior}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if !resp.State.Raw.IsNull() {
			t.Error("state still set, want it removed so the next plan recreates the group")
		}
	})

	t.Run("any other read error fails and names the id", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.fail[http.MethodGet] = http.StatusInternalServerError
		prior := stateOf(t, group("dg1", "laptops", gen.NewAttributesValueNull()))

		resp := resource.ReadResponse{State: prior}
		r.Read(ctx, resource.ReadRequest{State: prior}, &resp)

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "dg1") || !strings.Contains(msg, "500") {
			t.Errorf("diagnostics = %q, want the id and the status", msg)
		}
	})
}

func TestResourceUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("PUTs the whole plan to the id from state and writes the read-back", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser", Attributes: decodeAttributes(t, `{"screenLock":{"enabled":true,"negate":false}}`)})
		prior := stateOf(t, group("dg1", "laptops", plannedAttributes(t, `{"screenLock":{"enabled":true,"negate":false}}`)))
		planned := plannedAttributes(t, screenLockAndDisabledFirewall)

		resp := resource.UpdateResponse{State: prior}
		r.Update(ctx, resource.UpdateRequest{Plan: planOf(t, group("", "desktops", planned)), State: prior}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Update: %s", errorText(resp.Diagnostics))
		}
		puts := srv.puts["dg1"]
		if len(puts) != 1 || puts[0].Name != "desktops" || puts[0].Attributes == nil || puts[0].Attributes.ScreenLock == nil || puts[0].Attributes.Firewall == nil {
			t.Fatalf("PUT bodies for dg1 = %+v, want one full body named desktops", puts)
		}
		got := modelOf(t, resp.State)
		if got.Id.ValueString() != "dg1" || got.Name.ValueString() != "desktops" {
			t.Errorf("state id/name = %q/%q, want dg1/desktops", got.Id.ValueString(), got.Name.ValueString())
		}
		assertAttributesEqual(t, got.Attributes, planned)
	})

	t.Run("removing attributes PUTs none, which disables every check", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser", Attributes: decodeAttributes(t, `{"screenLock":{"enabled":true,"negate":false}}`)})
		prior := stateOf(t, group("dg1", "laptops", plannedAttributes(t, `{"screenLock":{"enabled":true,"negate":false}}`)))

		resp := resource.UpdateResponse{State: prior}
		r.Update(ctx, resource.UpdateRequest{Plan: planOf(t, group("dg1", "laptops", gen.NewAttributesValueNull())), State: prior}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Update: %s", errorText(resp.Diagnostics))
		}
		if puts := srv.puts["dg1"]; len(puts) != 1 || puts[0].Attributes != nil {
			t.Errorf("PUT bodies for dg1 = %+v, want one without attributes", puts)
		}
		if got := modelOf(t, resp.State); !got.Attributes.IsNull() {
			t.Errorf("state attributes = %v, want null", got.Attributes)
		}
	})

	t.Run("a rejected PUT fails and names the id", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser"})
		srv.fail[http.MethodPut] = http.StatusBadRequest
		prior := stateOf(t, group("dg1", "laptops", gen.NewAttributesValueNull()))

		resp := resource.UpdateResponse{State: prior}
		r.Update(ctx, resource.UpdateRequest{Plan: planOf(t, group("dg1", "desktops", gen.NewAttributesValueNull())), State: prior}, &resp)

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "Updating Device Group failed") || !strings.Contains(msg, "dg1") {
			t.Errorf("diagnostics = %q, want an update failure naming dg1", msg)
		}
	})

	t.Run("a failed read-back after the PUT says state is stale", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser"})
		srv.fail[http.MethodGet] = http.StatusInternalServerError
		prior := stateOf(t, group("dg1", "laptops", gen.NewAttributesValueNull()))

		resp := resource.UpdateResponse{State: prior}
		r.Update(ctx, resource.UpdateRequest{Plan: planOf(t, group("dg1", "desktops", gen.NewAttributesValueNull())), State: prior}, &resp)

		if len(srv.puts["dg1"]) != 1 {
			t.Errorf("PUTs for dg1 = %d, want 1", len(srv.puts["dg1"]))
		}
		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "could not read it back") || !strings.Contains(msg, "terraform refresh") {
			t.Errorf("diagnostics = %q, want the stale-state message", msg)
		}
	})
}

func TestResourceDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("deletes the id from state", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser"})
		prior := stateOf(t, group("dg1", "laptops", gen.NewAttributesValueNull()))

		resp := resource.DeleteResponse{State: prior}
		r.Delete(ctx, resource.DeleteRequest{State: prior}, &resp)

		if resp.Diagnostics.HasError() {
			t.Fatalf("Delete: %s", errorText(resp.Diagnostics))
		}
		if len(srv.deletes) != 1 || srv.deletes[0] != "dg1" {
			t.Errorf("deletes = %v, want [dg1]", srv.deletes)
		}
	})

	t.Run("a group already gone is not an error", func(t *testing.T) {
		t.Parallel()
		_, r := newGroupServer(t)
		prior := stateOf(t, group("gone", "laptops", gen.NewAttributesValueNull()))

		resp := resource.DeleteResponse{State: prior}
		r.Delete(ctx, resource.DeleteRequest{State: prior}, &resp)

		if resp.Diagnostics.HasError() {
			t.Errorf("Delete: %s", errorText(resp.Diagnostics))
		}
	})

	t.Run("a rejected delete fails and names the id", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Desktop Browser"})
		srv.fail[http.MethodDelete] = http.StatusBadRequest
		prior := stateOf(t, group("dg1", "laptops", gen.NewAttributesValueNull()))

		resp := resource.DeleteResponse{State: prior}
		r.Delete(ctx, resource.DeleteRequest{State: prior}, &resp)

		if msg := errorText(resp.Diagnostics); !strings.Contains(msg, "Deleting Device Group failed") || !strings.Contains(msg, "dg1") {
			t.Errorf("diagnostics = %q, want a delete failure naming dg1", msg)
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

	t.Run("imports name, platform and the enabled checks", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "laptops", Platform: "Mobile Browser", Attributes: decodeAttributes(t, screenLockAndDisabledFirewall)})

		resp := importThenRead(t, r, "dg1")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		got := modelOf(t, resp.State)
		if got.Id.ValueString() != "dg1" || got.Name.ValueString() != "laptops" || got.Platform.ValueString() != "Mobile Browser" {
			t.Errorf("state id/name/platform = %q/%q/%q, want dg1/laptops/Mobile Browser", got.Id.ValueString(), got.Name.ValueString(), got.Platform.ValueString())
		}
		assertAttributesEqual(t, got.Attributes, plannedAttributes(t, `{"screenLock":{"enabled":true,"negate":false}}`))
	})

	t.Run("a group with no enabled check imports with attributes null", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)
		srv.seed("dg1", Body{Name: "bare", Platform: "Chromebook"})

		resp := importThenRead(t, r, "dg1")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if got := modelOf(t, resp.State); !got.Attributes.IsNull() {
			t.Errorf("state attributes = %v, want null", got.Attributes)
		}
	})

	t.Run("an id with a slash is escaped, not routed elsewhere", func(t *testing.T) {
		t.Parallel()
		srv, r := newGroupServer(t)

		resp := importThenRead(t, r, "a/b")

		if resp.Diagnostics.HasError() {
			t.Fatalf("Read: %s", errorText(resp.Diagnostics))
		}
		if len(srv.paths) != 1 || srv.paths[0] != "GET /v1/device-groups/a%2Fb" {
			t.Errorf("requests = %v, want one GET for the escaped id", srv.paths)
		}
	})
}

func TestAPI_emptyIDIsRejectedBeforeAnyRequest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, r := newGroupServer(t)

	_, readErr := r.client.Read(ctx, "")
	updateErr := r.client.Update(ctx, "", Body{})
	deleteErr := r.client.Delete(ctx, "")

	for name, err := range map[string]error{"Read": readErr, "Update": updateErr, "Delete": deleteErr} {
		if err == nil || !strings.Contains(err.Error(), "id is empty") {
			t.Errorf("%s(\"\") error = %v, want one saying the id is empty", name, err)
		}
	}
	if len(srv.paths) != 0 {
		t.Errorf("requests = %v, want none", srv.paths)
	}
}
