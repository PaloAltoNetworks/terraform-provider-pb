// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_custom_application"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// Label names the resource in diagnostics.
const Label = "Custom Application"

var (
	_ resource.Resource                = (*Resource)(nil)
	_ resource.ResourceWithConfigure   = (*Resource)(nil)
	_ resource.ResourceWithImportState = (*Resource)(nil)
	_ resource.ResourceWithModifyPlan  = (*Resource)(nil)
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
	resp.TypeName = req.ProviderTypeName + "_custom_application"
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
	var plan gen.CustomApplicationModel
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
	var current gen.CustomApplicationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := current.Id.ValueString()
	api, err := r.client.Read(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		core.DropFromState(ctx, &resp.State, Label, id)
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, id, err)
		return
	}

	state := StateFromAPI(ctx, api, current, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, current gen.CustomApplicationModel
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
	var current gen.CustomApplicationModel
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
// None: every attribute is read back. tags/tagIDs are not here because they are
// not in the schema at all (ignored in generator_config.yml).
func ImportIgnores() []string { return nil }

// ModifyPlan runs the plan-time checks in plan.go. The scaffold's
// hold-at-prior-value merges are gone: schema.go's overrides (plain Optional,
// Default, UseStateForUnknown) already decide every unconfigured attribute.
func (r *Resource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Nothing to compare against on create, and nothing to check on destroy.
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	var config, state types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("category"), &config)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("category"), &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	validateCategoryRemoval(config, state, &resp.Diagnostics)
}
