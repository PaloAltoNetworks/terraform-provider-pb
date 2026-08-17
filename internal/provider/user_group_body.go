// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type userGroupCreateBody struct {
	ConfigurationVersion types.String `tfsdk:"configuration_version" json:"-"`
	CreatedAt            types.String `tfsdk:"created_at" json:"-"`
	Id                   types.String `tfsdk:"id" json:"-"`
	LastUpdated          types.String `tfsdk:"last_updated" json:"-"`
	Name                 types.String `tfsdk:"name" json:"name"`
	UserGroupId          types.String `tfsdk:"user_group_id" json:"-"`
	UserIds              []string     `tfsdk:"user_ids" json:"userIds"`
}

type userGroupUpdateBody struct {
	Users []userGroupMember `json:"users"`
}

type userGroupMember struct {
	UserId string `json:"userId"`
	Action string `json:"action"`
}

func userMembershipDelta(ctx context.Context, prior, desired types.List, diags *diag.Diagnostics) []userGroupMember {
	var p, d []string
	diags.Append(prior.ElementsAs(ctx, &p, false)...)
	diags.Append(desired.ElementsAs(ctx, &d, false)...)
	if diags.HasError() {
		return nil
	}
	priorSet := make(map[string]bool, len(p))
	for _, id := range p {
		priorSet[id] = true
	}
	desiredSet := make(map[string]bool, len(d))
	for _, id := range d {
		desiredSet[id] = true
	}
	users := make([]userGroupMember, 0)
	for _, id := range d {
		if !priorSet[id] {
			users = append(users, userGroupMember{UserId: id, Action: "add"})
		}
	}
	for _, id := range p {
		if !desiredSet[id] {
			users = append(users, userGroupMember{UserId: id, Action: "remove"})
		}
	}
	return users
}
