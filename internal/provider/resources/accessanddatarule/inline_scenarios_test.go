// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// These are the scenarios that planned, wrote and refreshed the rule resource, carried over to a rule
// written inside a container: the mechanics are the same, and so is what each one guards against.

// contentOfModel is the content of a rule model, as the state of a container holds it.
func contentOfModel(t *testing.T, model gen.AccessAndDataRuleModel) types.Object {
	t.Helper()
	ctx := context.Background()
	model.Id = types.StringValue("0RL01")
	raw, diags := rawFromModel(ctx, model)
	if diags.HasError() {
		t.Fatal(diags)
	}
	content, diags := contentFromRaw(ctx, raw)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return content
}

func newRule(ctx context.Context) types.Object { return types.ObjectNull(ContentType(ctx).AttrTypes) }

func boolOf(t *testing.T, v tftypes.Value) bool {
	t.Helper()
	var b bool
	if err := v.As(&b); err != nil {
		t.Fatalf("not a bool: %v", v)
	}
	return b
}

func planOf(t *testing.T, server *fakeServer, request PlanRequest) types.Object {
	t.Helper()
	content, diags := server.inline().Plan(context.Background(), request)
	if diags.HasError() {
		t.Fatal(diags)
	}
	return content
}

func TestInlinePlanMapsTheEchoedSections(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, "")

	content := planOf(t, server, PlanRequest{
		Name: "r", Config: inlineElement(t, planFor(t, minimalParts()), "r"), Prior: newRule(ctx), Private: fakePrivate{},
	})

	if v := contentAt(t, content, "applications", "saas", "specific", "web_classifications"); !v.IsKnown() || v.IsNull() {
		t.Errorf("web_classifications = %v, want a known empty list", v)
	}
	if v := contentAt(t, content, "applications", "private", "access_mode"); !v.Equal(tftypes.NewValue(tftypes.String, "none")) {
		t.Errorf("applications.private.access_mode = %v, want none for an omitted segment", v)
	}
	if v := contentAt(t, content, "scope", "users", "is_any"); !boolOf(t, v) {
		t.Errorf("scope.users.is_any = %v, want true for an omitted scope", v)
	}
}

// Removing a line from the configuration hands the value back to the server: the proposal carries the
// prior value for it, and the dry run, built from the configuration, resolves the server default.
func TestInlinePlanResetsAValueRemovedFromTheConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, "")

	explicitFalse := false
	before := minimalParts()
	before.tracking = &Tracking{LogLevel: "on", ShouldLogQueryParams: &explicitFalse}
	prior := contentOfModel(t, planFor(t, before))
	if boolOf(t, contentAt(t, prior, "tracking", "should_log_query_params")) {
		t.Fatal("the test setup is wrong: the prior must hold false")
	}

	// The record of the last apply is the request that wrote false, which is not the request now.
	private := fakePrivate{}
	private.record(core.AppliedKey(core.AppliedConfigKey, "r"), configBody(t, planFor(t, before)))

	content := planOf(t, server, PlanRequest{
		Name: "r", Config: inlineElement(t, planFor(t, minimalParts()), "r"), Prior: prior, PriorID: "0RL01", Private: private,
	})
	if !boolOf(t, contentAt(t, content, "tracking", "should_log_query_params")) {
		t.Error("want the server default true after the line was removed")
	}
	assertDryRuns(t, server, 1)
	_ = ctx
}

func TestInlinePlanKeepsAConfiguredValueTheServerDrops(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	parts := minimalParts()
	block := "block"
	parts.dataControls = &DataControls{Clipboard: &ClipboardControl{
		DataIn:  &ClipboardControlOptions{Active: true, Action: &block},
		DataOut: &ClipboardControlOptions{Active: false},
	}}
	server := newFakeServer(t, map[string]any{
		"clipboard": map[string]any{"dataIn": map[string]any{"active": true, "action": "block"}},
	}, "")

	content := planOf(t, server, PlanRequest{Name: "r", Config: inlineElement(t, planFor(t, parts), "r"), Prior: newRule(ctx), Private: fakePrivate{}})

	if v := contentAt(t, content, "data_controls", "clipboard", "data_out", "active"); boolOf(t, v) {
		t.Errorf("data_out.active = %v, want the configured false", v)
	}
	if v := contentAt(t, content, "data_controls", "clipboard", "data_out", "action"); !v.IsKnown() || !v.IsNull() {
		t.Errorf("data_out.action = %v, want null: the server stores nothing for data_out", v)
	}
}

func TestInlinePlanReducesPreloginAccess(t *testing.T) {
	t.Parallel()
	config := planFor(t, minimalParts())
	config.AuthenticationState = types.StringValue("unauthenticated")

	content := planOf(t, newFakeServer(t, nil, ""), PlanRequest{
		Name: "r", Config: inlineElement(t, config, "r"), Prior: newRule(context.Background()), Private: fakePrivate{},
	})
	if v := contentAt(t, content, "access", "mfa_required"); !v.IsKnown() || !v.IsNull() {
		t.Errorf("access.mfa_required = %v, want null: GET reports only the action of a pre-login rule", v)
	}
}

// A rule deleted outside Terraform and planned without a refresh: the dry-run PUT answers 404. That is not
// a plan error, and the plan is what was proposed.
func TestInlinePlanLeavesTheRuleAloneWhenItIsGone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, "")
	server.notFound = true

	config := planFor(t, minimalParts())
	prior := contentOfModel(t, config)
	content, diags := server.inline().Plan(ctx, PlanRequest{
		Name: "r", Config: inlineElement(t, config, "r"), Prior: prior, PriorID: "0RL01", Private: fakePrivate{},
	})
	if diags.HasError() {
		t.Fatalf("want no error for a rule that is gone, got %v", diags)
	}
	if !content.Equal(prior) {
		t.Error("want the proposed content, which is the prior one for an unchanged configuration")
	}
}

func TestInlinePlanDryRunsWhenThePlanDiffersFromTheState(t *testing.T) {
	t.Parallel()
	server := newFakeServer(t, nil, "")
	private := fakePrivate{}
	config := planFor(t, minimalParts())
	private.record(core.AppliedKey(core.AppliedConfigKey, "r"), configBody(t, config))

	drifted := config
	drifted.Description = types.StringValue("set outside Terraform")
	planOf(t, server, PlanRequest{
		Name: "r", Config: inlineElement(t, config, "r"), Prior: contentOfModel(t, drifted), PriorID: "0RL01", Private: private,
	})
	assertDryRuns(t, server, 1)
}

func TestInlinePlanDryRunsACreateWhateverIsRecorded(t *testing.T) {
	t.Parallel()
	server := newFakeServer(t, nil, "")
	private := fakePrivate{}
	config := planFor(t, minimalParts())
	private.record(core.AppliedKey(core.AppliedConfigKey, "r"), configBody(t, config))

	planOf(t, server, PlanRequest{Name: "r", Config: inlineElement(t, config, "r"), Prior: newRule(context.Background()), Private: private})

	assertDryRuns(t, server, 1)
	if posts := server.requestsTo("POST"); len(posts) != 1 || !posts[0].dryRun {
		t.Errorf("a rule with no state is dry-run as a create: %v", posts)
	}
}

// A change made outside Terraform means the request the last apply wrote no longer describes the rule, so
// the next plan must dry-run. Without that, a plan of an unconfigured value that changed would look
// unchanged and never reset it.
func TestInlinePlanResetsAnUnconfiguredValueChangedOutsideTerraform(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, storedRule(""))
	private := fakePrivate{}
	config := planFor(t, minimalParts())
	element, stored := created(t, server, private, config, "r", "")

	server.stored = strings.Replace(storedRule(""), `"shouldLogQueryParams":true`, `"shouldLogQueryParams":false`, 1)
	refreshed, diags := server.inline().Read(ctx, ReadRequest{ID: "0RL01", Name: "r", Prior: stored, Private: private})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if boolOf(t, contentAt(t, refreshed, "tracking", "should_log_query_params")) {
		t.Fatal("the refresh must show what was changed outside Terraform")
	}

	before := server.dryRuns.Load()
	content := planOf(t, server, PlanRequest{Name: "r", Config: element, Prior: refreshed, PriorID: "0RL01", Private: private})
	if server.dryRuns.Load() != before+1 {
		t.Errorf("the plan must dry-run, got %d more", server.dryRuns.Load()-before)
	}
	if !boolOf(t, contentAt(t, content, "tracking", "should_log_query_params")) {
		t.Error("the plan must reset the value the configuration leaves out to the server default")
	}
}

func readContent(t *testing.T, server *fakeServer, prior types.Object, private core.PrivateState) (types.Object, diag.Diagnostics) {
	t.Helper()
	return server.inline().Read(context.Background(), ReadRequest{ID: "0RL01", Name: "r", Prior: prior, Private: private})
}

func TestInlineReadKeepsAConfiguredDefaultTheServerOmits(t *testing.T) {
	t.Parallel()
	server, _, prior := omittedDefault(t)

	got, diags := readContent(t, server, contentOfModel(t, prior), fakePrivate{})
	if diags.HasError() {
		t.Fatal(diags)
	}
	assertDryRuns(t, server, 1)
	if v := contentAt(t, got, "data_controls", "clipboard", "data_out", "active"); boolOf(t, v) {
		t.Errorf("data_out.active = %v, want the configured false kept", v)
	}
}

func TestInlineReadShowsDriftInAKeptDefault(t *testing.T) {
	t.Parallel()
	stored := storedRule(`,"dataControls":{"clipboard":{` + clipboardIn +
		`,"dataOut":{"active":true,"action":"block","excludeOmnibox":false}}}`)
	server := newFakeServer(t, omittedDefaultResolved, stored)

	got, diags := readContent(t, server, contentOfModel(t, priorState(t, stored, clipboardWithInactiveOut())), fakePrivate{})
	if diags.HasError() {
		t.Fatal(diags)
	}
	if v := contentAt(t, got, "data_controls", "clipboard", "data_out", "active"); !boolOf(t, v) {
		t.Errorf("data_out.active = %v, want true: someone enabled it outside Terraform", v)
	}
}

// With no record, the first refresh asks and remembers, and the next one skips.
func TestInlineReadChecksOnceAndThenSkips(t *testing.T) {
	t.Parallel()
	server, stored, prior := omittedDefault(t)
	private := fakePrivate{}
	content := contentOfModel(t, prior)

	if _, diags := readContent(t, server, content, private); diags.HasError() {
		t.Fatal(diags)
	}
	assertDryRuns(t, server, 1)
	if !private.matches(core.AppliedKey(core.AppliedReadKey, "r"), responseOf(t, stored).fingerprint()) {
		t.Fatal("want the GET it checked recorded")
	}
	if _, diags := readContent(t, server, content, private); diags.HasError() {
		t.Fatal(diags)
	}
	assertDryRuns(t, server, 1)
}

// When the dry run cannot be made the read is taken as it is. That is a change of state, so the next plan
// must dry-run, and the unchecked GET must not be recorded as checked.
func TestInlineReadWithAFailingDryRunWarnsAndRecordsNothing(t *testing.T) {
	t.Parallel()
	server, _, prior := omittedDefault(t)
	server.failDryRuns = true
	private := fakePrivate{}
	private.record(core.AppliedKey(core.AppliedConfigKey, "r"), Body{Name: "the last apply"})

	_, diags := readContent(t, server, contentOfModel(t, prior), private)
	if diags.HasError() || diags.WarningsCount() != 1 {
		t.Fatalf("want one warning and no error, got %v", diags)
	}
	if private.has(core.AppliedKey(core.AppliedReadKey, "r")) {
		t.Error("want the unchecked GET not recorded")
	}
	if private.has(core.AppliedKey(core.AppliedConfigKey, "r")) {
		t.Error("want the config record forgotten: the state changed")
	}
}

// Priority and section change when another rule is inserted or moved. The content holds neither, so they
// must not cost a dry run.
func TestInlineReadIgnoresAChangeOfPriorityAndSection(t *testing.T) {
	t.Parallel()
	_, stored, prior := omittedDefault(t)
	private := fakePrivate{}
	private.record(core.AppliedKey(core.AppliedReadKey, "r"), responseOf(t, stored).fingerprint())
	moved := strings.Replace(stored, `"mode":"active",`, `"mode":"active","priority":9,"section":{"id":"0SC01","name":"Engineering"},`, 1)
	server := newFakeServer(t, omittedDefaultResolved, moved)

	if _, diags := readContent(t, server, contentOfModel(t, prior), private); diags.HasError() {
		t.Fatal(diags)
	}
	assertDryRuns(t, server, 0)
}

func TestInlineUpdateReplacesTheRecords(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, storedRule(""))
	private := fakePrivate{}
	config := planFor(t, minimalParts())
	_, stored := created(t, server, private, config, "r", "")

	changed := config
	changed.Description = types.StringValue("now described")
	element := inlineElement(t, changed, "r")
	if _, err := server.inline().Writer(private).UpdateRule(ctx, nodeFor(element, stored, "r"), "0RL01"); err != nil {
		t.Fatal(err)
	}
	if !private.matches(core.AppliedKey(core.AppliedConfigKey, "r"), configBody(t, changed)) {
		t.Error("want the config record to be the request this update wrote")
	}
}

func TestInlineFailedWritesKeepTheRecordsAndMakeNone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	config := planFor(t, minimalParts())

	t.Run("a failed update keeps the records", func(t *testing.T) {
		t.Parallel()
		server := newFakeServer(t, nil, storedRule(""))
		private := fakePrivate{}
		element, stored := created(t, server, private, config, "r", "")
		server.failWrites = true

		if _, err := server.inline().Writer(private).UpdateRule(ctx, nodeFor(element, stored, "r"), "0RL01"); err == nil {
			t.Fatal("want the failure")
		}
		if !private.matches(core.AppliedKey(core.AppliedConfigKey, "r"), configBody(t, config)) {
			t.Error("want the records of the last good apply kept")
		}
	})

	t.Run("a failed create records nothing", func(t *testing.T) {
		t.Parallel()
		server := newFakeServer(t, nil, storedRule(""))
		server.acceptWrites, server.failWrites = true, true
		private := fakePrivate{}
		element := inlineElement(t, config, "r")
		planned := planOf(t, server, PlanRequest{Name: "r", Config: element, Prior: newRule(ctx), Private: private})

		if _, _, err := server.inline().Writer(private).CreateRule(ctx, nodeFor(element, planned, "r"), ""); err == nil {
			t.Fatal("want the failure")
		}
		if len(private) != 0 {
			t.Errorf("want no record, got %v", private)
		}
	})
}

// A record that cannot be kept costs the next plan a dry run. It never fails the apply.
func TestInlineUnrecordableApplyOnlyWarns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := newFakeServer(t, nil, storedRule(""))
	config := planFor(t, minimalParts())
	element := inlineElement(t, config, "r")
	planned := planOf(t, server, PlanRequest{Name: "r", Config: element, Prior: newRule(ctx), Private: fakePrivate{}})
	server.acceptWrites = true

	writer := server.inline().Writer(failingPrivate{fakePrivate{}})
	id, content, err := writer.CreateRule(ctx, shared.OrderNode{
		Element: shared.OrderElement{Kind: shared.OrderKindRule, Count: 1, Object: element}, Name: "r", Kind: shared.OrderKindRule, Content: planned,
	}, "")
	if err != nil || id == "" || content.IsNull() {
		t.Fatalf("the apply must succeed: %v %q", err, id)
	}
	if writer.Diagnostics().WarningsCount() == 0 {
		t.Error("the writer must hand the warning on, so the container can show it")
	}
}

// The API has answered 404 for a rule it had just created. The rule is looked for again, and only a
// rule that stays missing is a failure.
func TestInlineWriteLooksAgainForARuleItJustWrote(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	config := planFor(t, minimalParts())
	element := inlineElement(t, config, "r")

	t.Run("found on the third read", func(t *testing.T) {
		t.Parallel()
		server := newFakeServer(t, nil, storedRule(""))
		planned := planOf(t, server, PlanRequest{Name: "r", Config: element, Prior: newRule(ctx), Private: fakePrivate{}})
		server.acceptWrites, server.notFoundFirst = true, 2

		id, _, err := server.inline().Writer(fakePrivate{}).CreateRule(ctx, nodeFor(element, planned, "r"), "")
		if err != nil || id != "0RL01" {
			t.Fatalf("a rule found on a later read is a success: %v %q", err, id)
		}
		if server.gets.Load() != 3 {
			t.Errorf("got %d reads, want 3", server.gets.Load())
		}
	})

	t.Run("still missing after the last read", func(t *testing.T) {
		t.Parallel()
		server := newFakeServer(t, nil, storedRule(""))
		planned := planOf(t, server, PlanRequest{Name: "r", Config: element, Prior: newRule(ctx), Private: fakePrivate{}})
		server.acceptWrites, server.notFoundFirst = true, 100

		id, _, err := server.inline().Writer(fakePrivate{}).CreateRule(ctx, nodeFor(element, planned, "r"), "")
		if err == nil || id != "0RL01" {
			t.Fatalf("the failure must say the rule is missing and still hand its id on for cleanup: %v %q", err, id)
		}
		if server.gets.Load() != readBackAttempts {
			t.Errorf("got %d reads, want %d", server.gets.Load(), readBackAttempts)
		}
	})
}
