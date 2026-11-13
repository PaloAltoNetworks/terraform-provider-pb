// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// Label names the resource in diagnostics.
const Label = "Access And Data Rule"

var (
	_ resource.Resource                   = (*Resource)(nil)
	_ resource.ResourceWithConfigure      = (*Resource)(nil)
	_ resource.ResourceWithImportState    = (*Resource)(nil)
	_ resource.ResourceWithModifyPlan     = (*Resource)(nil)
	_ resource.ResourceWithValidateConfig = (*Resource)(nil)
)

func NewResource() resource.Resource { return &Resource{} }

// Resource owns the lifecycle: it reads the plan, sequences the calls, and
// writes state. The HTTP is in client.go and the conversions are in body.go and
// state.go, so what is left here is the sequencing — which is where anything
// specific to this resource belongs.
type Resource struct {
	client API
}

func (r *Resource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_and_data_rule"
}

func (r *Resource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = Schema(ctx)
}

func (r *Resource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
	if !ok {
		return
	}
	r.client = API{http: c}
}

func (r *Resource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp, resp.Private)
}

// create takes the private state as an interface because the framework's own type cannot be built in
// a test. The same goes for update, read and modifyPlan.
func (r *Resource) create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse, private core.PrivateSetter) {
	var plan gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := BodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	written, err := r.client.Create(ctx, body)
	if err != nil {
		core.Failed(&resp.Diagnostics, "creating", Label, "", err)
		return
	}

	read, err := r.client.Read(ctx, written.Id)
	if err != nil {
		core.OrphanedAfterCreate(&resp.Diagnostics, Label, written.Id, err)
		return
	}

	r.reconcileState(ctx, req.Plan.Raw, plan, written, read, &resp.State, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		recordApplied(ctx, private, req.Config, read, &resp.Diagnostics)
	}
}

// Read hands its own response's private state to both reading and writing records: the framework
// pre-fills it with what is stored, and Read's request carries the same object.
func (r *Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.read(ctx, req, resp, resp.Private)
}

func (r *Resource) read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse, private core.PrivateState) {
	var prior gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := prior.Id.ValueString()
	read, err := r.client.Read(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		core.DropFromState(ctx, &resp.State, Label, id)
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, id, err)
		return
	}

	// The state was written from this very GET, and the check that kept or rejected each configured
	// value then still holds: there is nothing to compare and no dry run to make. The framework has
	// pre-filled the state and the private state, so returning keeps both.
	importing := prior.Name.IsNull()
	fingerprint := read.fingerprint()
	if !importing && core.HashMatches(ctx, private, core.AppliedReadKey, fingerprint) {
		return
	}

	readState := StateFromAPI(ctx, read, prior, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	readRaw, diags := core.ResolvedRaw(ctx, tfsdk.Plan{Schema: resp.State.Schema, Raw: req.State.Raw}, &readState)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	switch {
	case importing || readRaw.Equal(req.State.Raw):
		// An import starts from an id alone, with nothing to keep. A state that already equals the
		// read needs no dry run either.
		resp.State.Raw = readRaw
	default:
		// State and read differ: either a configured value the server stores differently (a default it
		// omits), which stays, or a change made outside Terraform, which shows as drift. A dry run of
		// the prior state tells them apart.
		body := BodyFromPlan(ctx, prior, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
		resolved, err := r.client.DryRunUpdate(ctx, id, body)
		if err != nil {
			resp.Diagnostics.AddWarning("Could not check the stored rule against the dry run",
				"Values the server stores differently from how they are configured may show as changes. "+err.Error())
			resp.State.Raw = readRaw
			break
		}
		r.reconcileState(ctx, req.State.Raw, prior, resolved, read, &resp.State, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	recordRefresh(ctx, private, resourceKeys, importing, req.State.Raw, resp.State.Raw, fingerprint, &resp.Diagnostics)
}

func (r *Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp, resp.Private)
}

func (r *Resource) update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse, private core.PrivateSetter) {
	var plan, current gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := BodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// The id comes from prior state: it is Computed, so the plan may carry it as
	// unknown, and an update cannot change it.
	id := current.Id.ValueString()
	written, err := r.client.Update(ctx, id, body)
	if err != nil {
		core.Failed(&resp.Diagnostics, "updating", Label, id, err)
		return
	}

	read, err := r.client.Read(ctx, id)
	if err != nil {
		core.StaleAfterUpdate(&resp.Diagnostics, Label, id, err)
		return
	}

	r.reconcileState(ctx, req.Plan.Raw, plan, written, read, &resp.State, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		recordApplied(ctx, private, req.Config, read, &resp.Diagnostics)
	}
}

func (r *Resource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var current gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := current.Id.ValueString()
	err := r.client.Delete(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		return // already gone: the desired end state
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "deleting", Label, id, err)
	}
}

func (r *Resource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// ImportIgnores lists attributes an import cannot recover — the ones the API
// accepts and never returns. The import acceptance test reads it.
//
// There are none. dlp_profile_id is recovered from the expanded dlpProfile and
// authentication_state from an absent field. A configured value the server does
// not store (a default it omits) is not recoverable, and an import of it shows
// one update that changes nothing on the server.
func ImportIgnores() []string { return nil }

// ModifyPlan plans every value from the server's dry run (plan.go), except for a rule that has not
// changed since the last apply. A configuration that still holds unknown values is not sent: its
// computed values stay unknown, and Terraform plans again during apply, when they are known.
func (r *Resource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	r.modifyPlan(ctx, req, resp, req.Private)
}

// reconcileState writes state from the read, keeping each planned value the server confirmed it
// stored as promised (core.Reconcile). planned is the plan after a write, or the prior state on
// refresh; resolved is the write's response, or a dry run of the prior state.
func (r *Resource) reconcileState(ctx context.Context, plannedRaw tftypes.Value, current gen.AccessAndDataRuleModel, resolved, read Response, state *tfsdk.State, diags *diag.Diagnostics) {
	resolvedState := StateFromAPI(ctx, resolved, current, diags)
	readState := StateFromAPI(ctx, read, current, diags)
	if diags.HasError() {
		return
	}

	holder := tfsdk.Plan{Schema: state.Schema, Raw: plannedRaw}
	resolvedRaw, d := core.ResolvedRaw(ctx, holder, &resolvedState)
	diags.Append(d...)
	readRaw, d := core.ResolvedRaw(ctx, holder, &readState)
	diags.Append(d...)
	if diags.HasError() {
		return
	}

	reconciled, err := core.Reconcile(plannedRaw, resolvedRaw, readRaw)
	if err != nil {
		diags.AddError("Could not reconcile the stored rule with the plan", err.Error())
		return
	}
	state.Raw = reconciled
}
