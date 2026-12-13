// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package ruletest is a fake rule server for unit tests of a resource that plans from the dry run, needing no credentials.
package ruletest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// ResolveFunc turns the request of a dry-run write into the resolved rule the server would return; Server sets its "id", and a nil result is treated as an empty rule.
type ResolveFunc func(request map[string]any) map[string]any

// Server answers a GET with Stored, fails the test on a write that is not a dry run, and counts dry runs in DryRuns.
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
		if resolved == nil {
			resolved = map[string]any{}
		}
		resolved["id"] = id

		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resolved)
	}))
	t.Cleanup(f.Close)
	return f
}

// APIClient is a provider client for the server.
func (f *Server) APIClient() *client.Client {
	c := client.New(f.URL, "token")
	c.InitialBackoff = time.Nanosecond
	c.MaxBackoff = time.Nanosecond
	c.RateLimitInitialWait = time.Nanosecond
	c.RateLimitProbeInterval = time.Nanosecond
	return c
}
