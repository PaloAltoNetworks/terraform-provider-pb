// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// Label names the resource in diagnostics.
const Label = "Access And Data Rule"

var (
	_ resource.Resource                     = (*Resource)(nil)
	_ resource.ResourceWithConfigure        = (*Resource)(nil)
	_ resource.ResourceWithConfigValidators = (*Resource)(nil)
	_ resource.ResourceWithImportState      = (*Resource)(nil)
	_ resource.ResourceWithModifyPlan       = (*Resource)(nil)
	_ resource.ResourceWithValidateConfig   = (*Resource)(nil)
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
	var plan gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := BodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id, err := r.client.Create(ctx, body)
	if err != nil {
		core.Failed(&resp.Diagnostics, "creating", Label, "", err)
		return
	}

	api, err := r.client.Read(ctx, id)
	if err != nil {
		core.OrphanedAfterCreate(&resp.Diagnostics, Label, id, err)
		return
	}

	// Fold into the plan, not a zero model, so write-only attributes survive.
	state := StateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	core.SetState(ctx, &resp.State, &state, Label, "create", &resp.Diagnostics)
}

func (r *Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	output, err := r.client.Read(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		core.DropFromState(ctx, &resp.State, Label, id)
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, id, err)
		return
	}

	state := StateFromAPI(ctx, output, data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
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
	if err := r.client.Update(ctx, id, body); err != nil {
		core.Failed(&resp.Diagnostics, "updating", Label, id, err)
		return
	}

	api, err := r.client.Read(ctx, id)
	if err != nil {
		core.StaleAfterUpdate(&resp.Diagnostics, Label, id, err)
		return
	}

	state := StateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	core.SetState(ctx, &resp.State, &state, Label, "update", &resp.Diagnostics)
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
// There are none. Everything the API drops from the read is reconstructed at
// decode: dlp_profile_id out of the expanded dlpProfile, authentication_state
// out of an absent field, and the mfaRequired booleans out of their absence.
func ImportIgnores() []string { return nil }

// ModifyPlan settles what the provider can predict before Terraform prints the
// diff. Left out, every Optional+Computed attribute the practitioner did not
// configure plans as "(known after apply)" — noise at best, and for an
// attribute the API echoes back unchanged, a diff that never converges.
//
// The per-attribute decisions are in plan.go.
func (r *Resource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Nothing to merge against on create, and nothing to merge into on destroy.
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	var plan, state gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	plan.AuthenticationState = getAuthenticationStatePlan(plan.AuthenticationState, state.AuthenticationState)
	plan.Description = getDescriptionPlan(plan.Description, state.Description)
	plan.Scope = getScopePlan(plan.Scope, state.Scope)

	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}
