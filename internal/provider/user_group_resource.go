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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

var _ resource.Resource = (*userGroupResource)(nil)

type userGroupResource struct {
	client userGroupClient
}

func NewUserGroupResource() resource.Resource {
	return &userGroupResource{}
}

func (r *userGroupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user_group"
}

func (r *userGroupResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	s := gen.UserGroupResourceSchema(ctx)
	if a, ok := s.Attributes["name"].(schema.StringAttribute); ok {
		a.PlanModifiers = append(a.PlanModifiers, stringplanmodifier.RequiresReplace())
		s.Attributes["name"] = a
	}
	shared.AttachUseStateForUnknown(&s, "id")
	resp.Schema = s
}

func (r *userGroupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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
	r.client = userGroupClient{http: client}
}

func (r *userGroupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan gen.UserGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	userIds := []string{}
	resp.Diagnostics.Append(plan.UserIds.ElementsAs(ctx, &userIds, false)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := userGroupCreateBody{
		Name:    plan.Name.ValueString(),
		UserIds: userIds,
	}

	api, err := r.client.CreateUserGroup(ctx, body)
	if err != nil {
		resp.Diagnostics.AddError("Create user_group failed", err.Error())
		return
	}

	id := api.Id
	if id == nil || *id == "" {
		resp.Diagnostics.AddError("Create user_group failed", "API returned no ID")
		return
	}

	api, err = r.client.GetUserGroup(ctx, *id)
	if err != nil {
		resp.Diagnostics.AddError("Read user_group after create failed", err.Error())
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, r.stateFromAPI(plan, api))...)
}

func (r *userGroupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state gen.UserGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	api, err := r.client.GetUserGroup(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Read user_group failed", err.Error())
		return
	}

	// user_ids is write-only for now, so state keeps whatever was configured.
	//
	// Membership is not part of the group object, and the only endpoint that
	// reports it — GET /v1/users?groupId= — does not accept configurationVersion
	// and so resolves only against the active version. A group created through the
	// API lives in the draft, where that endpoint cannot see it, so reading
	// membership back returns nothing and the next plan proposes adding every
	// member again. Rather than write that empty result into state, the configured
	// value is kept.
	//
	// The cost is that membership changed outside Terraform is not detected. That
	// ends as soon as /v1/users accepts configurationVersion (API_REQUESTS #4):
	// restore the ListMembers call below and drift detection comes back with it.
	//
	//	members, err := r.client.ListMembers(ctx, id)
	//	next.UserIds = mergeMembers(ctx, state.UserIds, members, &resp.Diagnostics)
	next := r.stateFromAPI(state, api)
	next.UserIds = state.UserIds
	resp.Diagnostics.Append(resp.State.Set(ctx, next)...)
}

func (r *userGroupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var state, plan gen.UserGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	users := userMembershipDelta(ctx, state.UserIds, plan.UserIds, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	if len(users) > 0 {
		if err := r.client.UpdateUserGroup(ctx, id, userGroupUpdateBody{Users: users}); err != nil {
			resp.Diagnostics.AddError("Update user_group failed", err.Error())
			return
		}
	}

	api, err := r.client.GetUserGroup(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError("Read user_group after update failed", err.Error())
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, r.stateFromAPI(plan, api))...)
}

func (r *userGroupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state gen.UserGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	if err := r.client.DeleteUserGroup(ctx, id); err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Delete user_group failed", err.Error())
	}
}

func (r *userGroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
