// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// storedRule is a GET body in the shape staging returns (TW-58085: unset SaaS lists as []), with dataControls left to each case.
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
	read.dropEmptySaasSpecificLists()    // TW-58085: temporary, API.Read does the same
	read.dropEmptyTenantConditionLists() // TW-60476: temporary, API.Read does the same
	read.dropEmptyTenantConditionLists() // TW-60476: temporary, API.Read does the same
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

func refresh(t *testing.T, server *fakeServer, prior gen.AccessAndDataRuleModel) tftypes.Value {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)
	priorRaw := testkit.RawFrom(t, s, prior)

	resp := resource.ReadResponse{State: tfsdk.State{Schema: s, Raw: priorRaw}}
	server.resource().Read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: s, Raw: priorRaw}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	return resp.State.Raw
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

	if n := server.DryRuns.Load(); n != 0 {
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

	if n := server.DryRuns.Load(); n != 1 {
		t.Errorf("dry runs = %d, want one to tell a kept default from drift", n)
	}
	if active := testkit.At(t, got, "data_controls", "clipboard", "data_out", "active"); !active.Equal(tftypes.NewValue(tftypes.Bool, false)) {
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

	if active := testkit.At(t, got, "data_controls", "clipboard", "data_out", "active"); !active.Equal(tftypes.NewValue(tftypes.Bool, true)) {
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

	if n := server.DryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none: an import has nothing to keep", n)
	}
	if name := testkit.At(t, got, "name"); !name.Equal(tftypes.NewValue(tftypes.String, "example")) {
		t.Errorf("name = %v, want the read", name)
	}
}
