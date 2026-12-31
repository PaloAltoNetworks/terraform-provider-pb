// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

type fakeAPI struct {
	srv *httptest.Server

	mu          sync.Mutex
	memberCalls []url.Values
	memberPaths []string
	memberHdrs  []string
}

func (f *fakeAPI) memberQueries() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.memberCalls)
}

// newFakeAPI serves the recorded group at /v1/user-groups/<id> and answers
// /v1/user-groups/<id>/members with whatever pages returns for the request's cursor.
func newFakeAPI(t *testing.T, groupStatus int, pages func(cursor string) string) (*fakeAPI, API) {
	t.Helper()

	f := &fakeAPI{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/user-groups/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/members") {
			f.mu.Lock()
			f.memberCalls = append(f.memberCalls, r.URL.Query())
			f.memberPaths = append(f.memberPaths, r.URL.Path)
			f.memberHdrs = append(f.memberHdrs, r.Header.Get("x-prisma-browser-preview"))
			f.mu.Unlock()
			fmt.Fprint(w, pages(r.URL.Query().Get("cursor")))
			return
		}
		if groupStatus != http.StatusOK {
			w.WriteHeader(groupStatus)
			return
		}
		fmt.Fprint(w, recordedResponse)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)

	return f, NewAPI(client.New(f.srv.URL, "token", ""))
}

func usersPage(next string, ids ...string) string {
	rows := make([]string, len(ids))
	for i, id := range ids {
		rows[i] = fmt.Sprintf(`{"id":%q,"name":"masked"}`, id)
	}
	info := `{"hasNextPage":false,"cursor":null}`
	if next != "" {
		info = fmt.Sprintf(`{"hasNextPage":true,"cursor":%q}`, next)
	}
	return fmt.Sprintf(`{"data":[%s],"pageInfo":%s}`, strings.Join(rows, ","), info)
}

func TestAPIRead_collectsMembersAcrossPages(t *testing.T) {
	t.Parallel()

	f, api := newFakeAPI(t, http.StatusOK, func(cursor string) string {
		switch cursor {
		case "":
			return usersPage("c2", "u1", "u2")
		case "c2":
			return usersPage("c3", "u3")
		default:
			return usersPage("", "u4")
		}
	})

	got, err := api.Read(context.Background(), "0UG01KTSYH5BVXJK935KHVYC413VT")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	if want := []string{"u1", "u2", "u3", "u4"}; !slices.Equal(got.UserIds, want) {
		t.Errorf("UserIds = %v, want %v", got.UserIds, want)
	}
	if got.Name != "DL John Doe - All" {
		t.Errorf("Name = %q, want the group fields decoded as well", got.Name)
	}

	calls := f.memberQueries()
	if len(calls) != 3 {
		t.Fatalf("member requests = %d, want 3, one per page", len(calls))
	}
	for i, wantCursor := range []string{"", "c2", "c3"} {
		q := calls[i]
		if f.memberPaths[i] != "/v1/user-groups/0UG01KTSYH5BVXJK935KHVYC413VT/members" {
			t.Errorf("page %d path = %q, want the group's members endpoint", i, f.memberPaths[i])
		}
		if f.memberHdrs[i] != "user-group-members" {
			t.Errorf("page %d preview header = %q, want user-group-members", i, f.memberHdrs[i])
		}
		if q.Has("groupId") {
			t.Errorf("page %d sent groupId, which is the active-only filter on /v1/users", i)
		}
		if q.Get("limit") == "" {
			t.Errorf("page %d has no limit", i)
		}
		if q.Get("cursor") != wantCursor {
			t.Errorf("page %d cursor = %q, want %q", i, q.Get("cursor"), wantCursor)
		}
		if got := q.Get("includeTotalCount"); got != "false" {
			t.Errorf("page %d includeTotalCount = %q, want false: Read never reads the count", i, got)
		}
	}
}

func TestAPIRead_emptyGroupHasNoMembers(t *testing.T) {
	t.Parallel()

	_, api := newFakeAPI(t, http.StatusOK, func(string) string { return usersPage("") })

	got, err := api.Read(context.Background(), "g1")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(got.UserIds) != 0 {
		t.Errorf("UserIds = %v, want none", got.UserIds)
	}
}

func TestAPIRead_missingGroupSkipsMembers(t *testing.T) {
	t.Parallel()

	f, api := newFakeAPI(t, http.StatusNotFound, func(string) string { return usersPage("") })

	_, err := api.Read(context.Background(), "gone")
	if !errors.Is(err, client.ErrNotFound) {
		t.Fatalf("err = %v, want client.ErrNotFound so the resource drops out of state", err)
	}
	if n := len(f.memberQueries()); n != 0 {
		t.Errorf("member requests = %d, want 0 for a group that does not exist", n)
	}
}

func TestAPIRead_stopsOnARepeatingCursor(t *testing.T) {
	t.Parallel()

	f, api := newFakeAPI(t, http.StatusOK, func(string) string { return usersPage("same", "u1") })

	_, err := api.Read(context.Background(), "g1")
	if err == nil {
		t.Fatal("Read returned no error for a cursor that never ends")
	}
	if n := len(f.memberQueries()); n != maxPages {
		t.Errorf("member requests = %d, want it to stop at %d", n, maxPages)
	}
}

func TestAPIRead_failsOnMoreMembersWithoutACursor(t *testing.T) {
	t.Parallel()

	_, api := newFakeAPI(t, http.StatusOK, func(string) string {
		return `{"data":[{"id":"u1"}],"pageInfo":{"hasNextPage":true,"cursor":null}}`
	})

	if _, err := api.Read(context.Background(), "g1"); err == nil {
		t.Fatal("Read returned a partial member list without an error")
	}
}

func TestAPIRead_dropsMembersRepeatedAcrossPages(t *testing.T) {
	t.Parallel()

	_, api := newFakeAPI(t, http.StatusOK, func(cursor string) string {
		if cursor == "" {
			return usersPage("c2", "u1", "u2")
		}
		return usersPage("", "u2", "u3")
	})

	got, err := api.Read(context.Background(), "g1")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if want := []string{"u1", "u2", "u3"}; !slices.Equal(got.UserIds, want) {
		t.Errorf("UserIds = %v, want %v", got.UserIds, want)
	}
}

func TestAPIRead_membersNotFoundIsNotAMissingGroup(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/user-groups/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/members") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, recordedResponse)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	_, err := NewAPI(client.New(srv.URL, "token", "")).Read(context.Background(), "g1")
	if err == nil {
		t.Fatal("Read returned no error when listing members answered 404")
	}
	if errors.Is(err, client.ErrNotFound) {
		t.Error("err matches ErrNotFound, so the resource would drop an existing group from state")
	}
}

func TestAPI_escapesAndRejectsGroupIDs(t *testing.T) {
	t.Parallel()

	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.EscapedPath())
		fmt.Fprint(w, `{}`)
	}))
	t.Cleanup(srv.Close)
	api := NewAPI(client.New(srv.URL, "token", ""))
	ctx := context.Background()

	_ = api.Update(ctx, "a/b?c", UpdateBody{})
	_ = api.Delete(ctx, "a/b?c")
	for _, p := range paths {
		if !strings.HasSuffix(p, "/v1/user-groups/a%2Fb%3Fc") {
			t.Errorf("request %q, want the id escaped into one path segment", p)
		}
	}

	paths = nil
	if _, err := api.GetGroup(ctx, ""); err == nil {
		t.Error("GetGroup with an empty id returned no error")
	}
	if err := api.Update(ctx, "", UpdateBody{}); err == nil {
		t.Error("Update with an empty id returned no error")
	}
	if err := api.Delete(ctx, ""); err == nil {
		t.Error("Delete with an empty id returned no error")
	}
	if len(paths) != 0 {
		t.Errorf("requests = %v, want none for an empty id", paths)
	}
}

func TestAPICreate_failsWithoutAnID(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{}`) }))
	t.Cleanup(srv.Close)

	if _, err := NewAPI(client.New(srv.URL, "token", "")).Create(context.Background(), Body{Name: "team"}); err == nil {
		t.Fatal("Create returned no error for a response without an id")
	}
}

// A row created or deleted while paging shifts the cursor window, so the same
// group can come back on two pages; it is still one match.
func TestIDsByNameCountsARowRepeatedAcrossPagesOnce(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") == "" {
			fmt.Fprint(w, `{"data":[{"id":"g1","name":"Eng"}],"pageInfo":{"hasNextPage":true,"cursor":"c2"}}`)
			return
		}
		fmt.Fprint(w, `{"data":[{"id":"g1","name":"Eng"}],"pageInfo":{"hasNextPage":false,"cursor":null}}`)
	}))
	t.Cleanup(srv.Close)

	ids, err := NewAPI(client.New(srv.URL, "token", "")).IDsByName(context.Background(), "Eng")
	if err != nil {
		t.Fatalf("IDsByName: %v", err)
	}
	if !slices.Equal(ids, []string{"g1"}) {
		t.Errorf("ids = %v, want [g1]", ids)
	}
}
