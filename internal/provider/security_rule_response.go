// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// securityRuleAPIResponse is the typed GET response.
type securityRuleAPIResponse struct {
	Id            string              `json:"id"`
	Name          string              `json:"name"`
	Mode          string              `json:"mode"`
	Description   *string             `json:"description"`
	Scope         shared.ScopeAPI     `json:"scope"`
	Section       *shared.RuleSection `json:"section"`
	PolicyProfile *shared.RuleSection `json:"policyProfile"`
	Controls      interface{}         `json:"controls"`
}

// stateFromAPI hand-builds typed state from API response. The base parameter
// carries configured values (description, scope, controls); we overlay server
// fields (id, name, mode) from the API. Computed fields (section, policy_profile,
// controls) are kept from the base for now (TODO: implement full marshal).
func (r *securityRuleResource) stateFromAPI(_ context.Context, api securityRuleAPIResponse, base gen.SecurityRuleModel) gen.SecurityRuleModel {
	m := base
	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.Mode = types.StringValue(api.Mode)
	m.Description = types.StringPointerValue(api.Description)
	return m
}
