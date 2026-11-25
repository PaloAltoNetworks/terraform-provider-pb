// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package ruletest is a fake rule server for the unit tests of a resource that plans from the
// server's dry run. It needs no credentials, so the tests run on every pull request.
package ruletest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// ResolveFunc is a resource's part of the fake: it turns the request of a dry-run write into the
// resolved rule the server would return. Server sets "id" on the result, so it need not.
type ResolveFunc func(request map[string]any) map[string]any

// Server answers like the rule endpoints:
//   - a GET returns Stored;
//   - a write that is not a dry run fails the test, because planning and refreshing must not save;
//   - a dry-run write is counted in DryRuns and answered with the resolved rule, whose id is
//     client.DryRunSentinelID for a POST and the id in the path for a PUT.
type Server struct {
	*httptest.Server
	DryRuns atomic.Int32
	// Stored is the body a GET returns.
	Stored string
	// DryRunStatus, when set, is the status every dry run answers with, and DryRunBody its body.
	DryRunStatus int
	DryRunBody   string
}

// New starts the server and closes it when the test ends.
func New(t *testing.T, stored string, resolve ResolveFunc) *Server {
	t.Helper()
	f := &Server{Stored: stored}

	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(f.Stored))
			return
		}
		if r.URL.Query().Get("dryRun") != "true" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.DryRuns.Add(1)
		if f.DryRunStatus != 0 {
			w.WriteHeader(f.DryRunStatus)
			_, _ = w.Write([]byte(f.DryRunBody))
			return
		}

		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decoding the request: %v", err)
		}

		id := any(client.DryRunSentinelID)
		if r.Method == http.MethodPut {
			id = r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		}
		resolved := resolve(request)
		resolved["id"] = id

		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resolved)
	}))
	t.Cleanup(f.Close)
	return f
}

// APIClient is a provider client for the server.
func (f *Server) APIClient() *client.Client { return client.New(f.URL, "token") }
