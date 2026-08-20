// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// securityRuleBody is the typed create/update request body, populated by
// req.Plan.Get — so it carries a tfsdk field for every schema attribute (the
// framework requires an exact struct<->object match) and json tags for the wire
// shape. name/mode are Required; description and scope are sent only when set.
//
// The server-owned attributes (id, section, policy_profile) exist only for the
// config<->struct match and are dropped from the wire via json:"-".
type securityRuleBody struct {
	Name        string            `tfsdk:"name" json:"name"`
	Mode        string            `tfsdk:"mode" json:"mode"`
	Description *string           `tfsdk:"description" json:"description,omitempty"`
	Scope       *shared.ScopeBody `tfsdk:"scope" json:"scope,omitempty"`
	Controls    interface{}       `tfsdk:"controls" json:"controls,omitempty"`

	Id            types.String `tfsdk:"id" json:"-"`
	PolicyProfile types.String `tfsdk:"policy_profile" json:"-"`
	Section       types.String `tfsdk:"section" json:"-"`
}
