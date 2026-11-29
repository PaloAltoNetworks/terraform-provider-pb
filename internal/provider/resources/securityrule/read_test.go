// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared/ruletest"
)

// storedRule is a GET body in the shape staging returns, with controls left to each case.
func storedRule(controls string) string {
	return `{"id":"0RL01","name":"example","mode":"active","description":"",
		"scope":{"users":{"isAny":true,"users":[],"userGroups":[],"excludedUsers":[],"excludedUserGroups":[]},
			"deviceGroups":{"isAny":true,"deviceGroups":[]},"publicIps":{"isAny":true,"publicIps":[]},
			"privateIps":{"isAny":true,"privateIps":[]},"locations":{"isAny":true,"locations":[]}},
		"controls":` + controls + `}`
}

// priorState is the state a previous apply left: what a GET of stored returned, with controls
// replaced by what the configuration said when controls is set.
func priorState(t *testing.T, stored string, controls *Controls) gen.SecurityRuleModel {
	t.Helper()
	var read Response
	if err := client.Decode([]byte(stored), &read); err != nil {
		t.Fatal(err)
	}
	var diags diag.Diagnostics
	prior := StateFromAPI(context.Background(), read, configFor(t, nil), &diags)
	if controls != nil {
		prior.Controls = controlsState(context.Background(), controls, &diags)
	}
	fatalOn(t, diags)
	return prior
}

func refresh(t *testing.T, server *ruletest.Server, prior gen.SecurityRuleModel) tftypes.Value {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)
	priorRaw := testkit.RawFrom(t, s, prior)

	resp := resource.ReadResponse{State: tfsdk.State{Schema: s, Raw: priorRaw}}
	resourceFor(server).Read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: s, Raw: priorRaw}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatal(resp.Diagnostics)
	}
	return resp.State.Raw
}

func allowAnyWithSaveAsPDF() *Controls {
	allowSaveAsPDF := true
	return &Controls{AllowedPrinters: &AllowedPrintersControl{Action: "allowAny", AllowSaveAsPDF: &allowSaveAsPDF}}
}

func TestReadMakesNoDryRunWhenStateEqualsTheRead(t *testing.T) {
	t.Parallel()

	stored := storedRule(`{"sessionRefresh":{"action":"enable","maxSessionDuration":"7days","onBrowserClosed":false}}`)
	server := newFakeServer(t, stored)

	refresh(t, server, priorState(t, stored, nil))

	if n := server.DryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none", n)
	}
}

// A configured value the server drops (here allow_save_as_pdf under allowAny, which validations.go
// rejects before planning) is told apart from drift by a dry run of the prior state, and kept.
func TestReadKeepsAConfiguredValueTheServerDrops(t *testing.T) {
	t.Parallel()

	stored := storedRule(`{"allowedPrinters":{"action":"allowAny"}}`)
	server := newFakeServer(t, stored)

	got := refresh(t, server, priorState(t, stored, allowAnyWithSaveAsPDF()))

	if n := server.DryRuns.Load(); n != 1 {
		t.Errorf("dry runs = %d, want one to tell a kept value from drift", n)
	}
	if v := testkit.At(t, got, "controls", "allowed_printers", "allow_save_as_pdf"); !v.Equal(tftypes.NewValue(tftypes.Bool, true)) {
		t.Errorf("allowed_printers.allow_save_as_pdf = %v, want the configured true kept", v)
	}
}

func TestReadShowsDrift(t *testing.T) {
	t.Parallel()

	stored := storedRule(`{"cast":{"action":"allow"}}`)
	server := newFakeServer(t, stored)

	got := refresh(t, server, priorState(t, stored, &Controls{Cast: &AllowBlockControl{Action: "block"}}))

	if v := testkit.At(t, got, "controls", "cast", "action"); !v.Equal(tftypes.NewValue(tftypes.String, "allow")) {
		t.Errorf("cast.action = %v, want allow: someone changed it outside Terraform", v)
	}
}

func TestReadAfterImportTakesTheRead(t *testing.T) {
	t.Parallel()

	stored := storedRule(`{"cast":{"action":"block"}}`)
	server := newFakeServer(t, stored)
	imported := configFor(t, nil)
	imported.Name = types.StringNull()
	imported.Mode = types.StringNull()
	imported.Id = types.StringValue("0RL01")

	got := refresh(t, server, imported)

	if n := server.DryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none: an import has nothing to keep", n)
	}
	if name := testkit.At(t, got, "name"); !name.Equal(tftypes.NewValue(tftypes.String, "example")) {
		t.Errorf("name = %v, want the read", name)
	}
	if action := testkit.At(t, got, "controls", "cast", "action"); !action.Equal(tftypes.NewValue(tftypes.String, "block")) {
		t.Errorf("cast.action = %v, want the read", action)
	}
}
