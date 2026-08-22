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
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

var (
	_ resource.Resource                = &securityRuleResource{}
	_ resource.ResourceWithConfigure   = &securityRuleResource{}
	_ resource.ResourceWithImportState = &securityRuleResource{}
)

func NewSecurityRuleResource() resource.Resource {
	return &securityRuleResource{}
}

type securityRuleResource struct {
	client securityRuleClient
}

func (r *securityRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_security_rule"
}

func (r *securityRuleResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	s := gen.SecurityRuleResourceSchema(ctx)

	// controls stays Required, as the spec declares. The API rejects both a
	// missing controls key and an empty one (minProperties: 1), so making it
	// optional would only turn a plan-time error into an apply-time 400.

	// description is Optional+Computed as generated, because the spec marks it
	// optional and the generator adds Computed by default. Nothing server-side
	// assigns it, though, and Computed tells Terraform the provider owns the value
	// — so removing it from configuration is silently ignored and it can never be
	// cleared. Dropping Computed makes a null config mean what it says.
	// stateFromAPI already normalises the API's "" back to null to match.
	if a, ok := s.Attributes["description"].(schema.StringAttribute); ok {
		a.Computed = false
		s.Attributes["description"] = a
	}

	// positioning is a placement directive the API accepts on write and never
	// returns. Generated as Optional+Computed, an unset one would stay unknown
	// after apply and Terraform would reject the result; and because nothing
	// echoes it, state simply keeps whatever was configured. Drop Computed here
	// and on its optional descendants so null means null at every level.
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

func (r *securityRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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
	r.client = securityRuleClient{http: c}
}

func (r *securityRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan gen.SecurityRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := bodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id, err := r.client.CreateSecurityRule(ctx, body)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error creating Security Rule",
			fmt.Sprintf("creating Security Rule (%s): %s", plan.Name.ValueString(), err),
		)
		return
	}

	// The create response carries only {id}; re-read for the full object.
	api, err := r.client.GetSecurityRule(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Security Rule after create",
			fmt.Sprintf("reading Security Rule (%s): %s", id, err),
		)
		return
	}

	state := stateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *securityRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data gen.SecurityRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	api, err := r.client.GetSecurityRule(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		tflog.Warn(ctx, "Security Rule not found, removing from state", map[string]any{"id": id})
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Security Rule",
			fmt.Sprintf("reading Security Rule (%s): %s", id, err),
		)
		return
	}

	state := stateFromAPI(ctx, api, data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *securityRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state gen.SecurityRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := bodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	if err := r.client.UpdateSecurityRule(ctx, id, body); err != nil {
		resp.Diagnostics.AddError(
			"Error updating Security Rule",
			fmt.Sprintf("updating Security Rule (%s): %s", id, err),
		)
		return
	}

	api, err := r.client.GetSecurityRule(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Security Rule after update",
			fmt.Sprintf("reading Security Rule (%s): %s", id, err),
		)
		return
	}

	newState := stateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *securityRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data gen.SecurityRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	err := r.client.DeleteSecurityRule(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		return // already gone: desired end state reached
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error deleting Security Rule",
			fmt.Sprintf("deleting Security Rule (%s): %s", id, err),
		)
	}
}

func (r *securityRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
