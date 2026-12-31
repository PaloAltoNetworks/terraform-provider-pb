// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_user_group"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

// Label names the resource in diagnostics.
const Label = "User Group"

var (
	_ resource.Resource                = (*Resource)(nil)
	_ resource.ResourceWithConfigure   = (*Resource)(nil)
	_ resource.ResourceWithImportState = (*Resource)(nil)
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
	resp.TypeName = req.ProviderTypeName + "_user_group"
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
	var plan gen.UserGroupModel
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
		core.Failed(&resp.Diagnostics, "creating", Label, "", explain(err))
		return
	}

	api, err := r.client.Read(ctx, id)
	if err != nil {
		core.OrphanedAfterCreate(&resp.Diagnostics, Label, id, err)
		return
	}

	// Fold into the plan, so any value the response does not carry keeps its planned value.
	state := StateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	diags := resp.State.Set(ctx, &state)
	resp.Diagnostics.Append(diags...)
}

func (r *Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var current gen.UserGroupModel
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
	var plan, current gen.UserGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := UpdateBodyFromPlan(ctx, plan, current, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// An update cannot change the id, so the prior state's is the one to use.
	id := current.Id.ValueString()
	if !body.Empty() { // an empty PUT is a 400
		if err := r.client.Update(ctx, id, body); err != nil {
			core.Failed(&resp.Diagnostics, "updating", Label, id, explain(err))
			return
		}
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
	diags := resp.State.Set(ctx, &state)
	resp.Diagnostics.Append(diags...)
}

func (r *Resource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var current gen.UserGroupModel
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
