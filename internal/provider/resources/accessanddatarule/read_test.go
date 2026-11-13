// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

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

// refresh is a refresh of a rule with nothing recorded in private state, as after an import or on state
// from before the records existed.
func refresh(t *testing.T, server *fakeServer, prior gen.AccessAndDataRuleModel) tftypes.Value {
	t.Helper()
	return refreshWith(t, server, prior, fakePrivate{})
}

// refreshWith keeps private state across calls, as Terraform does between commands that apply.
func refreshWith(t *testing.T, server *fakeServer, prior gen.AccessAndDataRuleModel, private core.PrivateState) tftypes.Value {
	t.Helper()
	resp := refreshResponse(t, server, prior, private)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	return resp.State.Raw
}

func refreshResponse(t *testing.T, server *fakeServer, prior gen.AccessAndDataRuleModel, private core.PrivateState) resource.ReadResponse {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)
	priorRaw := rawFrom(t, s, prior)

	resp := resource.ReadResponse{State: tfsdk.State{Schema: s, Raw: priorRaw}}
	server.resource().read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: s, Raw: priorRaw}}, &resp, private)
	return resp
}

func clipboardWithInactiveOut() *DataControls {
	block := "block"
	excludeOmnibox := false
	return &DataControls{Clipboard: &ClipboardControl{
		DataIn:  &ClipboardControlOptions{Active: true, Action: &block, ExcludeOmnibox: &excludeOmnibox},
		DataOut: &ClipboardControlOptions{Active: false},
	}}
}

func TestReadMakesNoDryRunWhenStateEqualsTheRead(t *testing.T) {
	t.Parallel()

	stored := storedRule("")
	server := newFakeServer(t, nil, stored)

	refresh(t, server, priorState(t, stored, nil))

	if n := server.dryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none", n)
	}
}

func TestReadKeepsAConfiguredDefaultTheServerOmits(t *testing.T) {
	t.Parallel()

	stored := storedRule(`,"dataControls":{"clipboard":{` + clipboardIn + `}}`)
	server := newFakeServer(t, map[string]any{"clipboard": map[string]any{
		"dataIn": map[string]any{"active": true, "action": "block", "excludeOmnibox": false},
	}}, stored)

	got := refresh(t, server, priorState(t, stored, clipboardWithInactiveOut()))

	if n := server.dryRuns.Load(); n != 1 {
		t.Errorf("dry runs = %d, want one to tell a kept default from drift", n)
	}
	if active := at(t, got, "data_controls", "clipboard", "data_out", "active"); !active.Equal(tftypes.NewValue(tftypes.Bool, false)) {
		t.Errorf("data_out.active = %v, want the configured false kept", active)
	}
}

func TestReadShowsDriftInAKeptDefault(t *testing.T) {
	t.Parallel()

	stored := storedRule(`,"dataControls":{"clipboard":{` + clipboardIn +
		`,"dataOut":{"active":true,"action":"block","excludeOmnibox":false}}}`)
	server := newFakeServer(t, map[string]any{"clipboard": map[string]any{
		"dataIn": map[string]any{"active": true, "action": "block", "excludeOmnibox": false},
	}}, stored)

	got := refresh(t, server, priorState(t, stored, clipboardWithInactiveOut()))

	if active := at(t, got, "data_controls", "clipboard", "data_out", "active"); !active.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("data_out.active = %v, want true: someone enabled it outside Terraform", active)
	}
}

func TestReadAfterImportTakesTheRead(t *testing.T) {
	t.Parallel()

	stored := storedRule("")
	server := newFakeServer(t, nil, stored)
	imported := planFor(t, minimalParts())
	imported.Name = types.StringNull()
	imported.Id = types.StringValue("0RL01")

	got := refresh(t, server, imported)

	if n := server.dryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none: an import has nothing to keep", n)
	}
	if name := at(t, got, "name"); !name.Equal(tftypes.NewValue(tftypes.String, "example")) {
		t.Errorf("name = %v, want the read", name)
	}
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

// The state was written from this GET, and the dry run that kept data_out then still answers the
// same, so there is nothing to ask again.
func TestReadSkipsTheDryRunWhenTheGetIsUnchanged(t *testing.T) {
	t.Parallel()
	server, stored, prior := omittedDefault(t)
	private := fakePrivate{}
	private.record(core.AppliedReadKey, responseOf(t, stored).fingerprint())

	got := refreshWith(t, server, prior, private)

	assertDryRuns(t, server, 0)
	if !got.Equal(rawFrom(t, Schema(context.Background()), prior)) {
		t.Error("want the state untouched, with the configured value kept")
	}
}

// With no record, the first refresh asks and remembers, and the next one skips.
func TestReadChecksOnceAndThenSkips(t *testing.T) {
	t.Parallel()
	server, stored, prior := omittedDefault(t)
	private := fakePrivate{}

	refreshWith(t, server, prior, private)

	assertDryRuns(t, server, 1)
	if !private.matches(core.AppliedReadKey, responseOf(t, stored).fingerprint()) {
		t.Fatal("want the GET it checked recorded")
	}

	refreshWith(t, server, prior, private)

	assertDryRuns(t, server, 1)
}

// The server returns the rule differently from before (an upgrade, a newly omitted default), but state
// still holds what it held. One dry run finds no drift, and the new GET is recorded.
func TestReadRecordsTheNewGetWhenTheStateIsUnchanged(t *testing.T) {
	t.Parallel()
	server, stored, prior := omittedDefault(t)
	private := fakePrivate{}
	private.record(core.AppliedConfigKey, Body{Name: "the last apply"})
	private.record(core.AppliedReadKey, Response{Name: "an older GET"})

	refreshWith(t, server, prior, private)

	assertDryRuns(t, server, 1)
	if !private.matches(core.AppliedReadKey, responseOf(t, stored).fingerprint()) {
		t.Error("want the new GET recorded")
	}
	if !private.matches(core.AppliedConfigKey, Body{Name: "the last apply"}) {
		t.Error("want the config record kept: nothing changed outside Terraform")
	}
}

// A change made outside Terraform means the request the last apply wrote no longer describes the rule,
// so the next plan must dry-run. Without that, a plan of an unconfigured value that changed would look
// like no change at all.
func TestReadForgetsTheConfigRecordOnDrift(t *testing.T) {
	t.Parallel()
	drifted := storedRule(`,"dataControls":{"clipboard":{` + clipboardIn +
		`,"dataOut":{"active":true,"action":"block","excludeOmnibox":false}}}`)
	unconfigured := strings.Replace(storedRule(""), `"shouldLogQueryParams":true`, `"shouldLogQueryParams":false`, 1)

	cases := map[string]struct {
		stored string
		prior  gen.AccessAndDataRuleModel
		check  func(t *testing.T, got tftypes.Value)
	}{
		"a configured value": {
			stored: drifted,
			prior:  priorState(t, drifted, clipboardWithInactiveOut()),
			check: func(t *testing.T, got tftypes.Value) {
				if active := at(t, got, "data_controls", "clipboard", "data_out", "active"); !active.Equal(tftypes.NewValue(tftypes.Bool, true)) {
					t.Errorf("data_out.active = %v, want true: someone enabled it outside Terraform", active)
				}
			},
		},
		"a value the configuration leaves out": {
			stored: unconfigured,
			prior:  priorState(t, storedRule(""), nil),
			check: func(t *testing.T, got tftypes.Value) {
				if v := at(t, got, "tracking", "should_log_query_params"); !v.Equal(tftypes.NewValue(tftypes.Bool, false)) {
					t.Errorf("tracking.should_log_query_params = %v, want false: someone changed it outside Terraform", v)
				}
			},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newFakeServer(t, omittedDefaultResolved, c.stored)
			private := fakePrivate{}
			private.record(core.AppliedConfigKey, Body{Name: "the last apply"})
			private.record(core.AppliedReadKey, Response{Name: "an older GET"})

			got := refreshWith(t, server, c.prior, private)

			c.check(t, got)
			assertDryRuns(t, server, 1)
			if private.has(core.AppliedConfigKey) {
				t.Error("want the config record forgotten")
			}
			if !private.matches(core.AppliedReadKey, Response{Name: "an older GET"}) {
				t.Error("want the read record left as it was: the next refresh looks again until an apply")
			}
		})
	}
}

func TestReadAfterImportRecordsTheGet(t *testing.T) {
	t.Parallel()
	stored := storedRule("")
	server := newFakeServer(t, nil, stored)
	imported := planFor(t, minimalParts())
	imported.Name = types.StringNull()
	imported.Id = types.StringValue("0RL01")
	private := fakePrivate{}

	refreshWith(t, server, imported, private)

	assertDryRuns(t, server, 0)
	if !private.matches(core.AppliedReadKey, responseOf(t, stored).fingerprint()) {
		t.Error("want the GET the import was filled from recorded")
	}
	if private.has(core.AppliedConfigKey) {
		t.Error("want no config record: no apply has written this rule")
	}
}

// When the dry run cannot be made the read is taken as it is. That is a change of state, so the next
// plan must dry-run, and the unchecked GET must not be recorded as checked.
func TestReadWithAFailingDryRunWarnsAndRecordsNothing(t *testing.T) {
	t.Parallel()
	server, _, prior := omittedDefault(t)
	server.failDryRuns = true
	private := fakePrivate{}
	private.record(core.AppliedConfigKey, Body{Name: "the last apply"})

	resp := refreshResponse(t, server, prior, private)

	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 1 {
		t.Fatalf("want one warning and no error, got %v", resp.Diagnostics)
	}
	if private.has(core.AppliedReadKey) {
		t.Error("want the unchecked GET not recorded")
	}
	if private.has(core.AppliedConfigKey) {
		t.Error("want the config record forgotten: the state changed")
	}
}

// Priority and section change when another rule is inserted or moved. State holds neither, so they
// must not cost a dry run.
func TestReadIgnoresAChangeOfPriorityAndSection(t *testing.T) {
	t.Parallel()
	_, stored, prior := omittedDefault(t)
	private := fakePrivate{}
	private.record(core.AppliedReadKey, responseOf(t, stored).fingerprint())
	moved := strings.Replace(stored, `"mode":"active",`, `"mode":"active","priority":9,"section":{"id":"0SC01","name":"Engineering"},`, 1)
	server := newFakeServer(t, omittedDefaultResolved, moved)

	refreshWith(t, server, prior, private)

	assertDryRuns(t, server, 0)
}
