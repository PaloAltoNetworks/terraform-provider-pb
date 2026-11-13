// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// fakeServer answers like staging (captured in the plan's "Server gaps"). A dry run repeats the
// request's applications, scope and authenticationState, renders access with mfaRequired, returns a
// fixed resolved tracking, and keeps of dataControls only resolvedControls. A GET returns stored.
//
// A real write (not a dry run) fails the test, which guards the plan and refresh tests against a
// request they should not make. A test of Create or Update sets acceptWrites; failWrites then makes
// the server answer them with an error.
type fakeServer struct {
	*httptest.Server
	dryRuns      atomic.Int32
	writes       atomic.Int32
	acceptWrites bool
	failWrites   bool
	failDryRuns  bool
	notFound     bool
	// notFoundFirst is how many GETs are answered 404 before the stored rule is returned.
	notFoundFirst    int32
	gets             atomic.Int32
	resolvedControls map[string]any
	stored           string

	mu       sync.Mutex
	requests []capturedRequest
}

// capturedRequest is a write or a dry run the server received.
type capturedRequest struct {
	method, path string
	dryRun       bool
	body         map[string]any
}

// requestsTo returns what the server received with the method, in order.
func (f *fakeServer) requestsTo(method string) []capturedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []capturedRequest
	for _, r := range f.requests {
		if r.method == method {
			out = append(out, r)
		}
	}
	return out
}

func newFakeServer(t *testing.T, resolvedControls map[string]any, stored string) *fakeServer {
	t.Helper()
	f := &fakeServer{resolvedControls: resolvedControls, stored: stored}

	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if f.notFound {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			if f.gets.Add(1) <= f.notFoundFirst {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(f.stored))
			return
		}
		dryRun := r.URL.Query().Get("dryRun") == "true"
		if !dryRun && !f.acceptWrites {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if dryRun {
			f.dryRuns.Add(1)
			if f.failDryRuns {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		} else {
			f.writes.Add(1)
			if f.failWrites {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}

		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decoding the request: %v", err)
		}
		f.mu.Lock()
		f.requests = append(f.requests, capturedRequest{method: r.Method, path: r.URL.Path, dryRun: dryRun, body: request})
		f.mu.Unlock()

		id := any(client.DryRunSentinelID)
		switch {
		case r.Method == http.MethodPut:
			id = r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		case !dryRun:
			id = "0RL01"
		}
		access, _ := request["access"].(map[string]any)
		if _, ok := access["mfaRequired"]; !ok && access != nil {
			access["mfaRequired"] = false
		}

		// The server defaults shouldLogQueryParams to true and keeps a value the request sets.
		shouldLogQueryParams := any(true)
		if sent, ok := request["tracking"].(map[string]any); ok {
			if v, ok := sent["shouldLogQueryParams"]; ok {
				shouldLogQueryParams = v
			}
		}

		resolved := map[string]any{
			"id":           id,
			"name":         request["name"],
			"mode":         request["mode"],
			"description":  "",
			"applications": request["applications"],
			"access":       access,
			"tracking":     map[string]any{"logLevel": "on", "shouldLogQueryParams": shouldLogQueryParams},
		}
		for _, echoed := range []string{"scope", "authenticationState"} {
			if v, ok := request[echoed]; ok {
				resolved[echoed] = v
			}
		}
		if f.resolvedControls != nil {
			resolved["dataControls"] = f.resolvedControls
		}

		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resolved)
	}))
	t.Cleanup(f.Close)
	return f
}

func rawFrom(t *testing.T, s schema.Schema, model gen.AccessAndDataRuleModel) tftypes.Value {
	t.Helper()
	holder := tfsdk.State{Schema: s}
	if diags := holder.Set(context.Background(), &model); diags.HasError() {
		t.Fatal(diags)
	}
	return holder.Raw
}

func at(t *testing.T, root tftypes.Value, steps ...string) tftypes.Value {
	t.Helper()
	path := tftypes.NewAttributePath()
	for _, step := range steps {
		path = path.WithAttributeName(step)
	}
	got, _, err := tftypes.WalkAttributePath(root, path)
	if err != nil {
		t.Fatalf("walking %v: %v", steps, err)
	}
	value, ok := got.(tftypes.Value)
	if !ok {
		t.Fatalf("walking %v: got %T, want a tftypes.Value", steps, got)
	}
	return value
}

func minimalParts() planParts {
	return planParts{
		applications: &ApplicationsAPI{
			Saas: &SaasAPI{AccessMode: "specific", Specific: &SaasSpecificAPI{Urls: UrlPatterns{"*://example.com/*"}}},
		},
		access:   &Access{Action: "allow"},
		tracking: &Tracking{LogLevel: "on"},
	}
}

// storedRule is a GET body in the shape staging returns, with dataControls left to each case.
func storedRule(dataControls string) string {
	return `{"id":"0RL01","name":"example","mode":"active","description":"",
		"scope":{"users":{"isAny":true,"users":[],"userGroups":[]},"deviceGroups":{"isAny":true,"deviceGroups":[]},
			"publicIps":{"isAny":true,"publicIps":[]},"privateIps":{"isAny":true,"privateIps":[]},
			"locations":{"isAny":true,"locations":[]}},
		"applications":{"saas":{"accessMode":"specific","specific":{"applicationIds":[],"urls":["*://example.com/*"],"webClassifications":[]}},
			"private":{"accessMode":"none"},"nonWeb":{"accessMode":"none"},"localDesktop":{"accessMode":"none"},
			"applicationGroups":{"accessMode":"none"}},
		"access":{"action":"allow","mfaRequired":false},
		"tracking":{"logLevel":"on","shouldLogQueryParams":true}` + dataControls + `}`
}

const clipboardIn = `"dataIn":{"active":true,"action":"block","excludeOmnibox":false}`

// priorState is the state a previous apply left: what a GET of stored returned, with dataControls
// replaced by what the configuration said.
func priorState(t *testing.T, stored string, dataControls *DataControls) gen.AccessAndDataRuleModel {
	t.Helper()
	var read Response
	if err := json.Unmarshal([]byte(stored), &read); err != nil {
		t.Fatal(err)
	}
	var diags diag.Diagnostics
	prior := StateFromAPI(context.Background(), read, planFor(t, minimalParts()), &diags)
	if dataControls != nil {
		prior.DataControls = dataControlsState(context.Background(), dataControls, &diags)
	}
	if diags.HasError() {
		t.Fatal(diags)
	}
	return prior
}

func clipboardWithInactiveOut() *DataControls {
	block := "block"
	excludeOmnibox := false
	return &DataControls{Clipboard: &ClipboardControl{
		DataIn:  &ClipboardControlOptions{Active: true, Action: &block, ExcludeOmnibox: &excludeOmnibox},
		DataOut: &ClipboardControlOptions{Active: false},
	}}
}

// A rule that configures a value the server leaves out: data_out is configured inactive, so state holds
// it, and neither the GET nor the dry run returns it.
const omittedDefaultControls = `,"dataControls":{"clipboard":{` + clipboardIn + `}}`

var omittedDefaultResolved = map[string]any{"clipboard": map[string]any{
	"dataIn": map[string]any{"active": true, "action": "block", "excludeOmnibox": false},
}}

func omittedDefault(t *testing.T) (*fakeServer, string, gen.AccessAndDataRuleModel) {
	t.Helper()
	stored := storedRule(omittedDefaultControls)
	return newFakeServer(t, omittedDefaultResolved, stored), stored, priorState(t, stored, clipboardWithInactiveOut())
}

func assertDryRuns(t *testing.T, server *fakeServer, want int32) {
	t.Helper()
	if n := server.dryRuns.Load(); n != want {
		t.Errorf("dry runs = %d, want %d", n, want)
	}
}

// configBody is the request the configuration asks for, which is what an apply records.
func configBody(t *testing.T, config gen.AccessAndDataRuleModel) Body {
	t.Helper()
	var diags diag.Diagnostics
	body := BodyFromPlan(context.Background(), config, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return body
}

func responseOf(t *testing.T, body string) Response {
	t.Helper()
	var r Response
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// sameFingerprint reports whether two GETs fingerprint the same, through the helpers the resource uses.
func sameFingerprint(a, b Response) bool {
	p := fakePrivate{}
	core.RecordHash(context.Background(), p, core.AppliedReadKey, a.fingerprint())
	return core.HashMatches(context.Background(), p, core.AppliedReadKey, b.fingerprint())
}

func init() { readBackDelay = time.Millisecond }
