// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// Label names the resource in diagnostics.
const Label = "Policy Positions"

var (
	_ resource.Resource              = (*Resource)(nil)
	_ resource.ResourceWithConfigure = (*Resource)(nil)
)

func NewResource() resource.Resource { return &Resource{} }

// Resource owns the lifecycle. The HTTP is in client.go, the ordering logic in
// moves.go, the conversions in body.go and state.go.
//
// Create and Update do the same thing, because there is nothing to create: the
// rules already exist and the resource only repositions them. Both are "apply
// the declared order", so both call apply below.
//
// There is no ImportState. The managed subset is a Terraform-side concept — the
// API has no object that says "these are the ids someone chose to manage" — so
// there is nothing an import could read. Write the positions list and apply; the
// first apply reorders nothing if the policy already matches.
type Resource struct {
	client API
}

func (r *Resource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy_positions"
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
	var plan Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	positions, ok := r.apply(ctx, plan, &resp.Diagnostics)
	if !ok {
		return
	}
	core.SetState(ctx, &resp.State, &positions, Label, "create", &resp.Diagnostics)
}

func (r *Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	positions, ok := r.apply(ctx, plan, &resp.Diagnostics)
	if !ok {
		return
	}
	core.SetState(ctx, &resp.State, &positions, Label, "update", &resp.Diagnostics)
}

// apply reorders the policy to match the plan and returns the state to write.
//
// The live order is fetched first for three reasons: to report a declared id
// that does not exist before the API rejects the batch opaquely, to catch a
// section_id that disagrees with reality, and to skip the PATCH entirely when
// the managed ids are already in the declared order — which is what keeps a
// no-op apply from writing an audit event per rule.
func (r *Resource) apply(ctx context.Context, plan Model, diags *diag.Diagnostics) (Model, bool) {
	policyType := plan.PolicyType.ValueString()

	live, err := r.client.ListOrder(ctx, policyType)
	if err != nil {
		core.Failed(diags, "reading", Label, policyType, err)
		return Model{}, false
	}

	body, ok := BodyFromPlan(ctx, plan, live, diags)
	if !ok {
		return Model{}, false
	}

	if !Converged(Items(plan.Positions), live) {
		moved, err := r.client.Move(ctx, policyType, body)
		if err != nil {
			core.Failed(diags, "reordering", Label, policyType, err)
			return Model{}, false
		}

		tflog.Debug(ctx, "reordered policy", map[string]any{
			"policy_type":                policyType,
			"move_operations_sent":       len(body.Moves),
			"affected_rules_or_sections": moved,
		})

		// Re-read: the state has to reflect where the items actually landed, not
		// where they were asked to land. A move is relative to a sibling, so the
		// resulting absolute order is the server's to decide.
		live, err = r.client.ListOrder(ctx, policyType)
		if err != nil {
			core.StaleAfterUpdate(diags, Label, policyType, err)
			return Model{}, false
		}
	}

	state := StateFromAPI(live, plan)
	state.Id = types.StringValue(policyType)
	return state, true
}

func (r *Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var current Model
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	policyType := current.PolicyType.ValueString()
	live, err := r.client.ListOrder(ctx, policyType)
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, policyType, err)
		return
	}

	state := StateFromAPI(live, current)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Delete is deliberately a no-op.
//
// There is nothing to delete. Removing the resource means Terraform stops
// managing the ordering; the rules keep the positions they have. Reordering them
// back to some earlier arrangement would be worse — there is no "before" to
// return to, and the practitioner did not ask for the policy to change.
func (r *Resource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}
