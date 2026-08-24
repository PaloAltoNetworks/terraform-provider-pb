// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_section"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// The four section resources are the same resource four times over, differing
// only in type name, base path and generated package. They are kept separate
// rather than folded behind a policy_type attribute so the resource type names
// match the four rule resources, and so a family that diverges later can do so
// without disturbing the others.

var (
	_ resource.Resource                = &securitySectionResource{}
	_ resource.ResourceWithConfigure   = &securitySectionResource{}
	_ resource.ResourceWithImportState = &securitySectionResource{}
)

func NewSecuritySectionResource() resource.Resource {
	return &securitySectionResource{}
}

type securitySectionResource struct {
	client sectionClient
}

func (r *securitySectionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_security_section"
}

func (r *securitySectionResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = sectionSchema(gen.SecuritySectionResourceSchema(ctx))
}

func (r *securitySectionResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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
	r.client = sectionClient{http: c, base: securitySectionPath}
}

func (r *securitySectionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan gen.SecuritySectionModel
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
			"Error creating Security Section",
			fmt.Sprintf("creating Security Section (%s): %s", plan.Name.ValueString(), err),
		)
		return
	}

	state := plan
	state.Id = types.StringValue(api.Id)
	state.Name = types.StringValue(api.Name)
	state.Priority = types.Int64Value(api.Priority)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *securitySectionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data gen.SecuritySectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	api, err := r.client.GetSection(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		tflog.Warn(ctx, "Security Section not found, removing from state", map[string]any{"id": id})
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Security Section",
			fmt.Sprintf("reading Security Section (%s): %s", id, err),
		)
		return
	}

	// positioning is write-only, so it keeps whatever state already holds.
	data.Id = types.StringValue(api.Id)
	data.Name = types.StringValue(api.Name)
	data.Priority = types.Int64Value(api.Priority)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *securitySectionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state gen.SecuritySectionModel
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
			"Error updating Security Section",
			fmt.Sprintf("updating Security Section (%s): %s", id, err),
		)
		return
	}

	// PATCH returns no body, so re-read for the recomputed priority.
	api, err := r.client.GetSection(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Security Section after update",
			fmt.Sprintf("reading Security Section (%s): %s", id, err),
		)
		return
	}

	newState := plan
	newState.Id = types.StringValue(api.Id)
	newState.Name = types.StringValue(api.Name)
	newState.Priority = types.Int64Value(api.Priority)
	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *securitySectionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data gen.SecuritySectionModel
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
			"Error deleting Security Section",
			fmt.Sprintf("deleting Security Section (%s): %s", id, err),
		)
	}
}

func (r *securitySectionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// sectionSchema applies the two adjustments every family needs. Taking and
// returning the generated schema keeps it a plain transformation rather than
// something hidden inside each resource.
func sectionSchema(s schema.Schema) schema.Schema {
	// positioning is a placement directive the API accepts on write and never
	// returns. Left Optional+Computed, an unset one would stay unknown after apply
	// and Terraform would reject the result. Drop Computed here and on its
	// optional descendants so null means null at every level.
	if a, ok := s.Attributes["positioning"].(schema.SingleNestedAttribute); ok {
		a.Computed = false
		if tgt, ok := a.Attributes["target"].(schema.SingleNestedAttribute); ok {
			if anchor, ok := tgt.Attributes["anchor"].(schema.SingleNestedAttribute); ok {
				anchor.Computed = false
				tgt.Attributes["anchor"] = anchor
			}
			if sid, ok := tgt.Attributes["section_id"].(schema.StringAttribute); ok {
				sid.Computed = false
				tgt.Attributes["section_id"] = sid
			}
			a.Attributes["target"] = tgt
		}
		s.Attributes["positioning"] = a
	}

	// id only. priority is server-assigned and recomputed whenever the section
	// moves, so anchoring it to prior state would plan a stale value.
	shared.AttachUseStateForUnknown(&s, "id")
	return s
}
