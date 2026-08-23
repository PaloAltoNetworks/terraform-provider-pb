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
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

var (
	_ resource.Resource                = &accessDataRuleResource{}
	_ resource.ResourceWithConfigure   = &accessDataRuleResource{}
	_ resource.ResourceWithImportState = &accessDataRuleResource{}
)

func NewAccessAndDataRuleResource() resource.Resource {
	return &accessDataRuleResource{}
}

type accessDataRuleResource struct {
	client accessDataRuleClient
}

func (r *accessDataRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_and_data_rule"
}

func (r *accessDataRuleResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	s := gen.AccessAndDataRuleResourceSchema(ctx)

	// description is generated Optional+Computed, because the spec marks it
	// optional and the generator adds Computed by default. Nothing server-side
	// assigns it, and Computed tells Terraform core the provider owns the value,
	// so removing it from configuration is silently ignored and it can never be
	// cleared. Dropping Computed makes a null config mean what it says;
	// accessAndDataRuleStateFromAPI already normalises the API's "" back to null.
	if a, ok := s.Attributes["description"].(schema.StringAttribute); ok {
		a.Computed = false
		s.Attributes["description"] = a
	}

	// positioning is a placement directive the API accepts on write and never
	// returns. Left Optional+Computed, an unset one would stay unknown after
	// apply and Terraform would reject the result. Drop Computed here and on its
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

	// id only. priority is server-assigned and recomputed whenever the rule moves,
	// so anchoring it to prior state would plan a stale value and fail the apply.
	shared.AttachUseStateForUnknown(&s, "id")

	resp.Schema = s
}

func (r *accessDataRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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
	r.client = accessDataRuleClient{http: c}
}

func (r *accessDataRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := accessAndDataRuleBodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id, err := r.client.CreateAccessAndDataRule(ctx, body)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error creating Access and Data Rule",
			fmt.Sprintf("creating Access and Data Rule (%s): %s", plan.Name.ValueString(), err),
		)
		return
	}

	// The create response carries only {id}; re-read for the full object.
	api, err := r.client.GetAccessAndDataRule(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Access and Data Rule after create",
			fmt.Sprintf("reading Access and Data Rule (%s): %s", id, err),
		)
		return
	}

	state := accessAndDataRuleStateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *accessDataRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	api, err := r.client.GetAccessAndDataRule(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		tflog.Warn(ctx, "Access and Data Rule not found, removing from state", map[string]any{"id": id})
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Access and Data Rule",
			fmt.Sprintf("reading Access and Data Rule (%s): %s", id, err),
		)
		return
	}

	state := accessAndDataRuleStateFromAPI(ctx, api, data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *accessDataRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := accessAndDataRuleBodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	if err := r.client.UpdateAccessAndDataRule(ctx, id, body); err != nil {
		resp.Diagnostics.AddError(
			"Error updating Access and Data Rule",
			fmt.Sprintf("updating Access and Data Rule (%s): %s", id, err),
		)
		return
	}

	api, err := r.client.GetAccessAndDataRule(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Access and Data Rule after update",
			fmt.Sprintf("reading Access and Data Rule (%s): %s", id, err),
		)
		return
	}

	newState := accessAndDataRuleStateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *accessDataRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	err := r.client.DeleteAccessAndDataRule(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		return // already gone: desired end state reached
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error deleting Access and Data Rule",
			fmt.Sprintf("deleting Access and Data Rule (%s): %s", id, err),
		)
	}
}

func (r *accessDataRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
