// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_section"
)

// See security_section_resource.go for why the four families are separate
// resources and for the shared sectionSchema helper.

var (
	_ resource.Resource                = &accessAndDataSectionResource{}
	_ resource.ResourceWithConfigure   = &accessAndDataSectionResource{}
	_ resource.ResourceWithImportState = &accessAndDataSectionResource{}
)

func NewAccessAndDataSectionResource() resource.Resource {
	return &accessAndDataSectionResource{}
}

type accessAndDataSectionResource struct {
	client sectionClient
}

func (r *accessAndDataSectionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_and_data_section"
}

func (r *accessAndDataSectionResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = sectionSchema(gen.AccessAndDataSectionResourceSchema(ctx))
}

func (r *accessAndDataSectionResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return // provider not yet configured
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T.", req.ProviderData),
		)
		return
	}
	r.client = sectionClient{http: c, base: accessAndDataSectionPath}
}

func (r *accessAndDataSectionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan gen.AccessAndDataSectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	positioning, d := plan.Positioning.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	body := sectionCreateBody{
		Name:        plan.Name.ValueString(),
		Positioning: sectionPositioningToBody(ctx, positioning, &resp.Diagnostics),
	}
	if resp.Diagnostics.HasError() {
		return
	}

	api, err := r.client.CreateSection(ctx, body)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error creating Access and Data Section",
			fmt.Sprintf("creating Access and Data Section (%s): %s", plan.Name.ValueString(), err),
		)
		return
	}

	state := plan
	state.Id = types.StringValue(api.Id)
	state.Name = types.StringValue(api.Name)
	state.Priority = types.Int64Value(api.Priority)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *accessAndDataSectionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data gen.AccessAndDataSectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	api, err := r.client.GetSection(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		tflog.Warn(ctx, "Access and Data Section not found, removing from state", map[string]any{"id": id})
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Access and Data Section",
			fmt.Sprintf("reading Access and Data Section (%s): %s", id, err),
		)
		return
	}

	// positioning is write-only, so it keeps whatever state already holds.
	data.Id = types.StringValue(api.Id)
	data.Name = types.StringValue(api.Name)
	data.Priority = types.Int64Value(api.Priority)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *accessAndDataSectionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state gen.AccessAndDataSectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	positioning, d := plan.Positioning.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	name := plan.Name.ValueString()
	body := sectionPatchBody{
		Name:        &name,
		Positioning: sectionPositioningToBody(ctx, positioning, &resp.Diagnostics),
	}
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	if err := r.client.UpdateSection(ctx, id, body); err != nil {
		resp.Diagnostics.AddError(
			"Error updating Access and Data Section",
			fmt.Sprintf("updating Access and Data Section (%s): %s", id, err),
		)
		return
	}

	// PATCH returns no body, so re-read for the recomputed priority.
	api, err := r.client.GetSection(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Access and Data Section after update",
			fmt.Sprintf("reading Access and Data Section (%s): %s", id, err),
		)
		return
	}

	newState := plan
	newState.Id = types.StringValue(api.Id)
	newState.Name = types.StringValue(api.Name)
	newState.Priority = types.Int64Value(api.Priority)
	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *accessAndDataSectionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data gen.AccessAndDataSectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	err := r.client.DeleteSection(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		return // already gone: desired end state reached
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error deleting Access and Data Section",
			fmt.Sprintf("deleting Access and Data Section (%s): %s", id, err),
		)
	}
}

func (r *accessAndDataSectionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
