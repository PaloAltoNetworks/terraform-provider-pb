// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

type userGroupAPIResponse struct {
	ConfigurationVersion *string `json:"configurationVersion"`
	CreatedAt            *string `json:"createdAt"`
	Id                   *string `json:"id"`
	LastUpdated          *string `json:"lastUpdated"`
	Name                 *string `json:"name"`
	UserGroupId          *string `json:"userGroupId"`
}

func (r *userGroupResource) stateFromAPI(m gen.UserGroupModel, data userGroupAPIResponse) *gen.UserGroupModel {
	m.Id = types.StringPointerValue(data.Id)
	m.Name = types.StringPointerValue(data.Name)
	m.CreatedAt = types.StringPointerValue(data.CreatedAt)
	m.LastUpdated = types.StringPointerValue(data.LastUpdated)
	m.ConfigurationVersion = types.StringPointerValue(data.ConfigurationVersion)
	m.UserGroupId = types.StringPointerValue(data.UserGroupId)
	if m.UserGroupId.IsNull() {
		m.UserGroupId = m.Id
	}
	return &m
}
