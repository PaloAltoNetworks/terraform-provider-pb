// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// userGroupCreateBody is the POST /v1/user-groups wire body. It is built field by
// field from the plan rather than via Plan.Get, so it carries no tfsdk tags and
// mirrors only what the spec declares as required: {name, userIds}.
type userGroupCreateBody struct {
	Name    string   `json:"name"`
	UserIds []string `json:"userIds"`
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
