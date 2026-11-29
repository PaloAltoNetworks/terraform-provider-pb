// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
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
func priorState(t *testing.T, stored string, controls *Controls) gen.CustomizationRuleModel {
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

func refresh(t *testing.T, server *ruletest.Server, prior gen.CustomizationRuleModel) tftypes.Value {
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

func TestReadMakesNoDryRunWhenStateEqualsTheRead(t *testing.T) {
	t.Parallel()

	stored := storedRule(`{"deploymentUpgrade":{"mode":"default","gracePeriodHours":4}}`)
	server := newFakeServer(t, stored)

	refresh(t, server, priorState(t, stored, nil))

	if n := server.DryRuns.Load(); n != 0 {
		t.Errorf("dry runs = %d, want none", n)
	}
}

// A configured value the server drops (here theme_color.color under userChoice) is told apart from
// drift by a dry run of the prior state, and kept.
func TestReadKeepsAConfiguredValueTheServerDrops(t *testing.T) {
	t.Parallel()

	stored := storedRule(`{"themeColor":{"mode":"userChoice"}}`)
	server := newFakeServer(t, stored)
	color := "#102A43"

	got := refresh(t, server, priorState(t, stored, &Controls{ThemeColor: &ColorControl{Mode: "userChoice", Color: &color}}))

	if n := server.DryRuns.Load(); n != 1 {
		t.Errorf("dry runs = %d, want one to tell a kept value from drift", n)
	}
	if v := testkit.At(t, got, "controls", "theme_color", "color"); !v.Equal(tftypes.NewValue(tftypes.String, color)) {
		t.Errorf("theme_color.color = %v, want the configured %s kept", v, color)
	}
}

func TestReadShowsDrift(t *testing.T) {
	t.Parallel()

	stored := storedRule(`{"incognito":{"action":"allow"}}`)
	server := newFakeServer(t, stored)

	got := refresh(t, server, priorState(t, stored, &Controls{Incognito: &ActionControl{Action: "block"}}))

	if v := testkit.At(t, got, "controls", "incognito", "action"); !v.Equal(tftypes.NewValue(tftypes.String, "allow")) {
		t.Errorf("incognito.action = %v, want allow: someone changed it outside Terraform", v)
	}
}

func TestReadAfterImportTakesTheRead(t *testing.T) {
	t.Parallel()

	stored := storedRule(`{"incognito":{"action":"block"}}`)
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
	if action := testkit.At(t, got, "controls", "incognito", "action"); !action.Equal(tftypes.NewValue(tftypes.String, "block")) {
		t.Errorf("incognito.action = %v, want the read", action)
	}
}
