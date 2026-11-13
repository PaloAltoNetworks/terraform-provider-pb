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
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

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

// Priority and section change when another rule is inserted or moved. State never holds them, so a
// change in either must not look like a change in the rule.
func TestFingerprintIgnoresWhatStateNeverHolds(t *testing.T) {
	t.Parallel()
	before := responseOf(t, storedRule(""))

	moved := before
	moved.Priority = 7
	sectionID, sectionName := "0SC01", "Engineering"
	moved.Section = &shared.SectionRef{Id: &sectionID, Name: &sectionName}

	if !sameFingerprint(before, moved) {
		t.Error("want a change of priority and section to leave the fingerprint alone")
	}
}

func TestFingerprintSeesWhatStateIsMadeFrom(t *testing.T) {
	t.Parallel()
	before := responseOf(t, storedRule(""))
	const tracking = `"tracking":{"logLevel":"on","shouldLogQueryParams":true}`

	cases := []struct{ name, from, to string }{
		{"tracking", tracking, `"tracking":{"logLevel":"off","sessionRecording":false}`},
		{"access", `"access":{"action":"allow","mfaRequired":false}`, `"access":{"action":"block","mfaRequired":false}`},
		{"mode", `"mode":"active"`, `"mode":"monitor"`},
		{"data controls", tracking, tracking + `,"dataControls":{"clipboard":{` + clipboardIn + `}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			body := storedRule("")
			if !strings.Contains(body, c.from) {
				t.Fatalf("%q is not in the stored rule", c.from)
			}
			changed := responseOf(t, strings.Replace(body, c.from, c.to, 1))

			if sameFingerprint(before, changed) {
				t.Errorf("want a change of %s to change the fingerprint", c.name)
			}
		})
	}
}

// applyCase is one Create or Update against the fake server. The plan is the state an apply would
// leave for this server (priorState), and the configuration is the minimal one.
type applyCase struct {
	config, plan, prior gen.AccessAndDataRuleModel
}

func newApplyCase(t *testing.T, stored string) applyCase {
	t.Helper()
	plan := priorState(t, stored, nil)
	return applyCase{config: planFor(t, minimalParts()), plan: plan, prior: plan}
}

func (c applyCase) create(t *testing.T, server *fakeServer, private core.PrivateSetter) resource.CreateResponse {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)
	resp := resource.CreateResponse{State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(ctx), nil)}}
	server.resource().create(ctx, resource.CreateRequest{
		Config: tfsdk.Config{Schema: s, Raw: rawFrom(t, s, c.config)},
		Plan:   tfsdk.Plan{Schema: s, Raw: rawFrom(t, s, c.plan)},
	}, &resp, private)
	return resp
}

func (c applyCase) update(t *testing.T, server *fakeServer, private core.PrivateSetter) resource.UpdateResponse {
	t.Helper()
	ctx := context.Background()
	s := Schema(ctx)
	priorRaw := rawFrom(t, s, c.prior)
	resp := resource.UpdateResponse{State: tfsdk.State{Schema: s, Raw: priorRaw}}
	server.resource().update(ctx, resource.UpdateRequest{
		Config: tfsdk.Config{Schema: s, Raw: rawFrom(t, s, c.config)},
		Plan:   tfsdk.Plan{Schema: s, Raw: rawFrom(t, s, c.plan)},
		State:  tfsdk.State{Schema: s, Raw: priorRaw},
	}, &resp, private)
	return resp
}

// what an apply records, checked against what the plan and the refresh will compute.
func assertRecorded(t *testing.T, private fakePrivate, config gen.AccessAndDataRuleModel, stored string) {
	t.Helper()
	ctx := context.Background()

	var diags diag.Diagnostics
	body := BodyFromPlan(ctx, config, &diags)
	if !core.HashMatches(ctx, private, core.AppliedConfigKey, body) {
		t.Error("want the config record to be the fingerprint of the request the configuration asks for")
	}
	if !core.HashMatches(ctx, private, core.AppliedReadKey, responseOf(t, stored).fingerprint()) {
		t.Error("want the read record to be the fingerprint of the GET the state was written from")
	}
}

func TestCreateRecordsWhatTheApplyWrote(t *testing.T) {
	t.Parallel()
	stored := storedRule("")
	server := newFakeServer(t, nil, stored)
	server.acceptWrites = true
	private := fakePrivate{}

	resp := newApplyCase(t, stored).create(t, server, private)

	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 0 {
		t.Fatal(resp.Diagnostics)
	}
	assertRecorded(t, private, planFor(t, minimalParts()), stored)
	if n := server.writes.Load(); n != 1 {
		t.Errorf("writes = %d, want one", n)
	}
}

// The apply replaces the records of the apply before it.
func TestUpdateReplacesTheRecords(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stored := storedRule("")
	server := newFakeServer(t, nil, stored)
	server.acceptWrites = true
	private := fakePrivate{}
	core.RecordHash(ctx, private, core.AppliedConfigKey, Body{Name: "old"})
	core.RecordHash(ctx, private, core.AppliedReadKey, Response{Name: "old"})

	resp := newApplyCase(t, stored).update(t, server, private)

	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() != 0 {
		t.Fatal(resp.Diagnostics)
	}
	assertRecorded(t, private, planFor(t, minimalParts()), stored)
}

// A write the server refused changed nothing, so what the earlier apply recorded still describes the
// rule.
func TestFailedUpdateKeepsTheRecords(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stored := storedRule("")
	server := newFakeServer(t, nil, stored)
	server.acceptWrites, server.failWrites = true, true
	private := fakePrivate{}
	core.RecordHash(ctx, private, core.AppliedConfigKey, Body{Name: "old"})
	core.RecordHash(ctx, private, core.AppliedReadKey, Response{Name: "old"})

	resp := newApplyCase(t, stored).update(t, server, private)

	if !resp.Diagnostics.HasError() {
		t.Fatal("want the refused write to fail the update")
	}
	if !core.HashMatches(ctx, private, core.AppliedConfigKey, Body{Name: "old"}) ||
		!core.HashMatches(ctx, private, core.AppliedReadKey, Response{Name: "old"}) {
		t.Error("want the earlier records untouched")
	}
}

func TestFailedCreateRecordsNothing(t *testing.T) {
	t.Parallel()
	stored := storedRule("")
	server := newFakeServer(t, nil, stored)
	server.acceptWrites, server.failWrites = true, true
	private := fakePrivate{}

	resp := newApplyCase(t, stored).create(t, server, private)

	if !resp.Diagnostics.HasError() {
		t.Fatal("want the refused write to fail the create")
	}
	if private.has(core.AppliedConfigKey) || private.has(core.AppliedReadKey) {
		t.Error("want nothing recorded for a rule that was not created")
	}
}

// The rule is written by the time the records are, so a record that cannot be kept must not fail the
// apply. It costs a dry run later.
func TestUnrecordableApplyOnlyWarns(t *testing.T) {
	t.Parallel()
	stored := storedRule("")
	server := newFakeServer(t, nil, stored)
	server.acceptWrites = true

	created := newApplyCase(t, stored).create(t, server, failingPrivate{fakePrivate{}})
	updated := newApplyCase(t, stored).update(t, server, failingPrivate{fakePrivate{}})

	for name, d := range map[string]struct{ errors, warnings int }{
		"create": {created.Diagnostics.ErrorsCount(), created.Diagnostics.WarningsCount()},
		"update": {updated.Diagnostics.ErrorsCount(), updated.Diagnostics.WarningsCount()},
	} {
		if d.errors != 0 || d.warnings == 0 {
			t.Errorf("%s: errors = %d, warnings = %d, want a warning and no error", name, d.errors, d.warnings)
		}
	}
	if created.State.Raw.IsNull() {
		t.Error("want the state written even though the records were not")
	}
}
