// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

var _ resource.Resource = (*securityRuleResource)(nil)

type securityRuleResource struct {
	client securityRuleClient
}

func NewSecurityRuleResource() resource.Resource {
	return &securityRuleResource{}
}

func (r *securityRuleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_security_rule"
}

func (r *securityRuleResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	s := gen.SecurityRuleResourceSchema(ctx)
	for _, p := range []string{"id"} {
		shared.AttachUseStateForUnknown(&s, p)
	}
	resp.Schema = s
}

func (r *securityRuleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Configure Resource Type",
			fmt.Sprintf("Expected *client.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}
	r.client = securityRuleClient{http: client}
}

func (r *securityRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var body securityRuleBody
	resp.Diagnostics.Append(req.Plan.Get(ctx, &body)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id, err := r.client.CreateSecurityRule(ctx, body)
	if err != nil {
		resp.Diagnostics.AddError("Create security_rule failed", err.Error())
		return
	}

	api, err := r.client.GetSecurityRule(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError("Read security_rule after create failed", err.Error())
		return
	}

	var plan gen.SecurityRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, r.stateFromAPI(ctx, api, plan))...)
}

func (r *securityRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state gen.SecurityRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	api, err := r.client.GetSecurityRule(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Read security_rule failed", err.Error())
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, r.stateFromAPI(ctx, api, state))...)
}

func (r *securityRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var body securityRuleBody
	resp.Diagnostics.Append(req.Plan.Get(ctx, &body)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var state gen.SecurityRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	if err := r.client.UpdateSecurityRule(ctx, id, body); err != nil {
		resp.Diagnostics.AddError("Update security_rule failed", err.Error())
		return
	}

	api, err := r.client.GetSecurityRule(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError("Read security_rule after update failed", err.Error())
		return
	}

	var plan gen.SecurityRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, r.stateFromAPI(ctx, api, plan))...)
}

func (r *securityRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state gen.SecurityRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	if err := r.client.DeleteSecurityRule(ctx, id); err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Delete security_rule failed", err.Error())
	}
}

func (r *securityRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
