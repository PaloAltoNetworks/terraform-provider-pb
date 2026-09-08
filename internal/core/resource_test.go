// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

// A minimal resource, standing in for a real one so the engine can be exercised
// without a tenant. note is the write-only attribute: the fake API accepts it
// and never returns it, which is the shape positioning has on a real rule.

type fakeModel struct {
	Id   types.String `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
	Note types.String `tfsdk:"note"`
}

type fakeBody struct {
	Name string  `json:"name"`
	Note *string `json:"note,omitempty"`
}

type fakeResponse struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

func fakeSchema() schema.Schema {
	return schema.Schema{Attributes: map[string]schema.Attribute{
		"id":   schema.StringAttribute{Computed: true},
		"name": schema.StringAttribute{Required: true},
		"note": schema.StringAttribute{Optional: true},
	}}
}

// fakeAPI records what it was asked to do and answers from an in-memory store.
type fakeAPI struct {
	stored     map[string]fakeResponse
	nextID     string
	calls      []string
	readErr    error
	createErr  error
	deleteErr  error
	failReadOn string // id whose Read fails, to exercise the post-write error path
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{stored: map[string]fakeResponse{}, nextID: "id-1"}
}

func (a *fakeAPI) Create(_ context.Context, body fakeBody) (string, error) {
	a.calls = append(a.calls, "create")
	if a.createErr != nil {
		return "", a.createErr
	}
	a.stored[a.nextID] = fakeResponse{Id: a.nextID, Name: body.Name}
	return a.nextID, nil
}

func (a *fakeAPI) Read(_ context.Context, id string) (fakeResponse, error) {
	a.calls = append(a.calls, "read")
	if a.readErr != nil {
		return fakeResponse{}, a.readErr
	}
	if id == a.failReadOn {
		return fakeResponse{}, errors.New("boom")
	}
	got, ok := a.stored[id]
	if !ok {
		return fakeResponse{}, client.ErrNotFound
	}
	return got, nil
}

func (a *fakeAPI) Update(_ context.Context, id string, body fakeBody) error {
	a.calls = append(a.calls, "update")
	a.stored[id] = fakeResponse{Id: id, Name: body.Name}
	return nil
}

func (a *fakeAPI) Delete(_ context.Context, id string) error {
	a.calls = append(a.calls, "delete")
	if a.deleteErr != nil {
		return a.deleteErr
	}
	delete(a.stored, id)
	return nil
}

type fakeDefinition struct {
	api *fakeAPI
	// dropID reproduces the classic bug: StateFromAPI never assigns the id, so
	// it is still unknown after apply.
	dropID bool
}

func (d fakeDefinition) Meta() Meta { return Meta{Name: "fake", Label: "Fake"} }

func (d fakeDefinition) Schema(context.Context) schema.Schema { return fakeSchema() }

func (d fakeDefinition) API(*client.Client) API[fakeBody, fakeResponse] { return d.api }

func (d fakeDefinition) ID(m fakeModel) string { return m.Id.ValueString() }

func (d fakeDefinition) BodyFromPlan(_ context.Context, plan fakeModel, _ *diag.Diagnostics) fakeBody {
	return fakeBody{Name: plan.Name.ValueString(), Note: OptionalString(plan.Note)}
}

func (d fakeDefinition) StateFromAPI(_ context.Context, api fakeResponse, base fakeModel, _ *diag.Diagnostics) fakeModel {
	m := base
	if !d.dropID {
		m.Id = types.StringValue(api.Id)
	}
	m.Name = types.StringValue(api.Name)
	// note is deliberately untouched: the response does not carry it.
	return m
}

// engineFor builds a configured engine, bypassing Configure so the test does not
// need an HTTP client.
func engineFor(def fakeDefinition) *resourceEngine[fakeModel, fakeBody, fakeResponse] {
	return &resourceEngine[fakeModel, fakeBody, fakeResponse]{def: def, api: def.api}
}

// value builds a raw state/plan value. An empty string means unknown.
func value(ctx context.Context, id, name, note string) tftypes.Value {
	objType := fakeSchema().Type().TerraformType(ctx)
	str := func(s string) tftypes.Value {
		if s == "" {
			return tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
		}
		if s == "<null>" {
			return tftypes.NewValue(tftypes.String, nil)
		}
		return tftypes.NewValue(tftypes.String, s)
	}
	return tftypes.NewValue(objType, map[string]tftypes.Value{
		"id": str(id), "name": str(name), "note": str(note),
	})
}

func TestEngineCreate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api := newFakeAPI()
	e := engineFor(fakeDefinition{api: api})
	s := fakeSchema()

	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	e.Create(ctx, resource.CreateRequest{
		Plan: tfsdk.Plan{Schema: s, Raw: value(ctx, "", "n", "kept")},
	}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
	}

	// The create response carries only an id, so the engine must re-read.
	if got := strings.Join(api.calls, ","); got != "create,read" {
		t.Errorf("calls = %q, want \"create,read\"", got)
	}

	var state fakeModel
	if d := resp.State.Get(ctx, &state); d.HasError() {
		t.Fatalf("reading state: %v", d)
	}
	if state.Id.ValueString() != "id-1" {
		t.Errorf("id = %q, want id-1", state.Id.ValueString())
	}
	// The write-only attribute must survive: the response never carried it, and
	// StateFromAPI folded into the plan.
	if state.Note.ValueString() != "kept" {
		t.Errorf("note = %v, want \"kept\": a write-only attribute must be carried over from the plan",
			state.Note)
	}
}

// TestEngineCreateReportsUnknowns is the control arm for checkNoUnknowns: a
// definition that forgets to assign the id must fail with a diagnostic naming
// the attribute, not with Terraform's opaque core error.
func TestEngineCreateReportsUnknowns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api := newFakeAPI()
	e := engineFor(fakeDefinition{api: api, dropID: true})
	s := fakeSchema()

	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	e.Create(ctx, resource.CreateRequest{
		Plan: tfsdk.Plan{Schema: s, Raw: value(ctx, "", "n", "<null>")},
	}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error: id was left unknown after create")
	}
	joined := diagnosticsText(resp.Diagnostics)
	if !strings.Contains(joined, "id") {
		t.Errorf("diagnostic does not name the offending attribute:\n%s", joined)
	}
	if !strings.Contains(joined, "unknown") {
		t.Errorf("diagnostic does not mention unknown values:\n%s", joined)
	}
}

// TestEngineCreateOrphanMessage covers the worst error path: the write succeeded
// and the read-back failed, so the object exists with no state entry. The
// message has to say so, or the practitioner deletes the state file and makes
// the orphan permanent (KNOWN_ISSUES.md #10).
func TestEngineCreateOrphanMessage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api := newFakeAPI()
	api.failReadOn = "id-1"
	e := engineFor(fakeDefinition{api: api})
	s := fakeSchema()

	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s}}
	e.Create(ctx, resource.CreateRequest{
		Plan: tfsdk.Plan{Schema: s, Raw: value(ctx, "", "n", "<null>")},
	}, resp)

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error when the read-back fails")
	}
	joined := diagnosticsText(resp.Diagnostics)
	for _, want := range []string{"id-1", "terraform import"} {
		if !strings.Contains(strings.ToLower(joined), strings.ToLower(want)) {
			t.Errorf("diagnostic does not mention %q:\n%s", want, joined)
		}
	}
}

// TestEngineReadRemovesMissing covers a resource deleted out of band: Read must
// drop it from state rather than erroring, so the next plan recreates it.
func TestEngineReadRemovesMissing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api := newFakeAPI() // empty store: nothing to find
	e := engineFor(fakeDefinition{api: api})
	s := fakeSchema()

	resp := &resource.ReadResponse{State: tfsdk.State{Schema: s, Raw: value(ctx, "gone", "n", "<null>")}}
	e.Read(ctx, resource.ReadRequest{
		State: tfsdk.State{Schema: s, Raw: value(ctx, "gone", "n", "<null>")},
	}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("a missing resource must not error: %v", resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		t.Error("state was not removed for a resource that no longer exists")
	}
}

// TestEngineDeleteIsIdempotent covers a resource already gone: deleting it is
// the desired end state, not an error.
func TestEngineDeleteIsIdempotent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api := newFakeAPI()
	api.deleteErr = client.ErrNotFound
	e := engineFor(fakeDefinition{api: api})
	s := fakeSchema()

	resp := &resource.DeleteResponse{State: tfsdk.State{Schema: s}}
	e.Delete(ctx, resource.DeleteRequest{
		State: tfsdk.State{Schema: s, Raw: value(ctx, "gone", "n", "<null>")},
	}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("deleting an already-absent resource must succeed: %v", resp.Diagnostics)
	}
}

// TestEngineUpdateUsesPriorID checks the id comes from prior state rather than
// the plan, where it may legitimately be unknown.
func TestEngineUpdateUsesPriorID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	api := newFakeAPI()
	api.stored["id-1"] = fakeResponse{Id: "id-1", Name: "old"}
	e := engineFor(fakeDefinition{api: api})
	s := fakeSchema()

	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s}}
	e.Update(ctx, resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: value(ctx, "", "new", "<null>")},
		State: tfsdk.State{Schema: s, Raw: value(ctx, "id-1", "old", "<null>")},
	}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
	}
	if got := api.stored["id-1"].Name; got != "new" {
		t.Errorf("stored name = %q, want new", got)
	}

	var state fakeModel
	if d := resp.State.Get(ctx, &state); d.HasError() {
		t.Fatalf("reading state: %v", d)
	}
	if state.Id.ValueString() != "id-1" {
		t.Errorf("id = %q, want id-1", state.Id.ValueString())
	}
}

func diagnosticsText(diags diag.Diagnostics) string {
	var b strings.Builder
	for _, d := range diags {
		b.WriteString(d.Summary())
		b.WriteString("\n")
		b.WriteString(d.Detail())
		b.WriteString("\n")
	}
	return b.String()
}
