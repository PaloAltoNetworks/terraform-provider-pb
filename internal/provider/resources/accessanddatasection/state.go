// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Every attribute of the section itself is assigned unconditionally. Preferring the value Terraform
// already holds would hide a rename made in the dashboard. The rules are not here: the resource sets
// placements and unlisted from the policy listing.
func StateFromAPI(_ context.Context, api Response, current Model, _ *diag.Diagnostics) Model {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)

	return m
}
