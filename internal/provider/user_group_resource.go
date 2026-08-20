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
	// id and user_group_id are the same server-assigned value (user_group_id is
	// this resource's id_attr); anchoring both keeps an unchanged resource from
	// re-planning them as "known after apply".
	for _, p := range []string{"id", "user_group_id"} {
		shared.AttachUseStateForUnknown(&s, p)
	}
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

	id := state.UserGroupId.ValueString()
	api, err := r.client.GetUserGroup(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Read user_group failed", err.Error())
		return
	}

	// Membership is not part of the group object; read it separately so drift is
	// visible and an imported group comes back with its members.
	members, err := r.client.ListMembers(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading user group membership",
			fmt.Sprintf("listing members of user group (%s): %s", id, err),
		)
		return
	}

	next := r.stateFromAPI(state, api)
	next.UserIds = mergeMembers(ctx, state.UserIds, members, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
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

	id := state.UserGroupId.ValueString()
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

	id := state.UserGroupId.ValueString()
	if err := r.client.DeleteUserGroup(ctx, id); err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Delete user_group failed", err.Error())
	}
}

func (r *userGroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("user_group_id"), req, resp)
}
