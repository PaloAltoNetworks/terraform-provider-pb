// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// userGroupAPIResponse is the user-group wire response. Endpoints populate
// different subsets: the GET returns {id, name}, create/update return
// {id, userGroupId}. Absent fields decode to nil.
type userGroupAPIResponse struct {
	Id   *string `json:"id"`
	Name *string `json:"name"`

	// Read-only metadata. The resource ignores these — nothing configures them —
	// but the data sources expose them, and one decode shape serves both.
	CreatedAt   *string `json:"createdAt"`
	LastUpdated *string `json:"lastUpdated"`
	Provider    *string `json:"provider"`
}

// stateFromAPI overlays the API response onto m (the plan on create/update, prior
// state on read). Only fields the API actually echoes are overwritten — name is
// already known in the plan, so silently nulling it when an endpoint omits it
// would trip "provider produced inconsistent result after apply".
func (r *userGroupResource) stateFromAPI(m gen.UserGroupModel, data userGroupAPIResponse) *gen.UserGroupModel {
	m.Id = types.StringPointerValue(data.Id)
	if data.Name != nil {
		m.Name = types.StringValue(*data.Name)
	}
	return &m
}
