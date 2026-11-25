// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// DryRunRule is the sequencing of a rule that plans from the server's dry run
// (wiki/decisions/use-the-dry-run-for-plans.md):
//   - ModifyPlan sends the configuration to the dry run and plans the resolved values.
//   - ReconcileState writes state after a write, or on refresh, from the read, keeping each planned
//     value the server confirmed it stored as promised.
//   - Refresh dry-runs the prior state when it differs from the read, to tell a kept default from drift.
//
// A resource supplies only what differs per rule. M is its model, B its request body and R its
// response; the response is in the GET shape, so a resolved rule and a read go through State alike.
type DryRunRule[M, B, R any] struct {
	// Label names the resource in diagnostics.
	Label string
	// Enabled is false until the resource is configured with a client.
	Enabled func() bool
	// Body builds the request from a model: the configuration when planning, the prior state on refresh.
	Body func(ctx context.Context, model M, diags *diag.Diagnostics) B
	// State converts a response into a model, with current supplying what the response does not carry.
	State func(ctx context.Context, api R, current M, diags *diag.Diagnostics) M
	// DryRunCreate and DryRunUpdate are the resource's dry-run calls.
	DryRunCreate func(ctx context.Context, body B) (R, error)
	DryRunUpdate func(ctx context.Context, id string, body B) (R, error)
}

// dryRunEnabled is true when the configuration can be sent to the server's dry run. A configuration
// that still holds unknown values cannot be, so its computed values stay unknown until Terraform
// plans again during apply, when they are known.
func (d DryRunRule[M, B, R]) dryRunEnabled(req resource.ModifyPlanRequest) bool {
	return d.Enabled() && req.Config.Raw.IsFullyKnown()
}

// ModifyPlan sends the configuration to the server's dry run and writes the resolved values into every
// Computed attribute the configuration left null. A destroy, and a configuration that still holds
// unknown values, are left as proposed. The body is built from the config, not the plan: the plan
// carries prior state for unset attributes, which would mean "keep" where a full replace means
// "reset to the default".
func (d DryRunRule[M, B, R]) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || !d.dryRunEnabled(req) {
		return
	}

	var config, plan M
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := d.Body(ctx, config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	creating := req.State.Raw.IsNull()
	id := ""
	var api R
	var err error
	if creating {
		api, err = d.DryRunCreate(ctx, body)
	} else {
		var stateID types.String
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("id"), &stateID)...)
		if resp.Diagnostics.HasError() {
			return
		}
		id = stateID.ValueString()
		api, err = d.DryRunUpdate(ctx, id, body)
	}
	// The rule was deleted outside Terraform and the plan runs without a refresh. There is nothing
	// to resolve against; the plan stays as Terraform proposed it, as it did before the dry run.
	if errors.Is(err, client.ErrNotFound) {
		return
	}
	if err != nil {
		// The server rejecting the rule fails the plan with its message.
		if client.IsRejection(err) {
			core.Failed(&resp.Diagnostics, "dry-running", d.Label, id, err)
			return
		}
		// The dry run could not run: keep the plan as proposed, as Refresh does on refresh.
		resp.Diagnostics.AddWarning("Could not resolve the plan with the server's dry run",
			"Computed values stay unknown until apply. "+err.Error())
		return
	}

	resolved := d.State(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	raw, diags := core.ResolvedRaw(ctx, resp.Plan, &resolved)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if creating {
		// The dry run's id is a placeholder; the real one exists only after the apply.
		marked, err := core.MarkUnknown(raw, tftypes.NewAttributePath().WithAttributeName("id"))
		if err != nil {
			resp.Diagnostics.AddError("Could not apply the dry-run result to the plan", err.Error())
			return
		}
		raw = marked
	}
	core.MergeResolved(ctx, req.Config, &resp.Plan, raw, &resp.Diagnostics)
}

// ReconcileState writes state from the read, keeping each planned value the server confirmed it
// stored as promised (core.Reconcile). plannedRaw is the plan after a write, or the prior state on
// refresh; resolved is the write's response, or a dry run of the prior state.
func (d DryRunRule[M, B, R]) ReconcileState(ctx context.Context, plannedRaw tftypes.Value, current M, resolved, read R, state *tfsdk.State, diags *diag.Diagnostics) {
	resolvedState := d.State(ctx, resolved, current, diags)
	readState := d.State(ctx, read, current, diags)
	if diags.HasError() {
		return
	}

	holder := tfsdk.Plan{Schema: state.Schema, Raw: plannedRaw}
	resolvedRaw, dd := core.ResolvedRaw(ctx, holder, &resolvedState)
	diags.Append(dd...)
	readRaw, dd := core.ResolvedRaw(ctx, holder, &readState)
	diags.Append(dd...)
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

// Refresh writes state after a Read's GET. prior is the state before the refresh and read is what the
// GET returned.
//
// An import starts from an id alone, with nothing to keep, and a state that already equals the read
// needs no dry run either; both take the read. Otherwise state and read differ: either a configured
// value the server stores differently (a default it omits), which stays, or a change made outside
// Terraform, which shows as drift. A dry run of the prior state tells them apart. When it cannot
// run, the read is taken with a warning.
func (d DryRunRule[M, B, R]) Refresh(ctx context.Context, id string, prior M, read R, priorState tfsdk.State, resp *resource.ReadResponse) {
	readState := d.State(ctx, read, prior, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	readRaw, diags := core.ResolvedRaw(ctx, tfsdk.Plan{Schema: resp.State.Schema, Raw: priorState.Raw}, &readState)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// A rule always has a name, so a state without one holds nothing but the imported id.
	var name types.String
	resp.Diagnostics.Append(priorState.GetAttribute(ctx, path.Root("name"), &name)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if name.IsNull() || readRaw.Equal(priorState.Raw) {
		resp.State.Raw = readRaw
		return
	}

	body := d.Body(ctx, prior, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resolved, err := d.DryRunUpdate(ctx, id, body)
	if err != nil {
		resp.Diagnostics.AddWarning("Could not check the stored rule against the dry run",
			"Values the server stores differently from how they are configured may show as changes. "+err.Error())
		resp.State.Raw = readRaw
		return
	}
	d.ReconcileState(ctx, priorState.Raw, prior, resolved, read, &resp.State, &resp.Diagnostics)
}
