// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_section"
)

// StateFromAPI folds a response into current — whatever Terraform already holds
// for this resource, which is the plan on create and update and the prior state
// on read. An attribute the response does not carry survives by not being
// assigned; one the API owns must be assigned unconditionally, or drift goes
// unnoticed.
//
// TODO:
//
//	m.Name = types.StringValue(api.Name)
//	m.Description = core.StringOrNull(api.Description)  // "" reads back as null
func StateFromAPI(ctx context.Context, api Response, current gen.CustomizationSectionModel, diags *diag.Diagnostics) gen.CustomizationSectionModel {
	m := current

	m.Id = types.StringValue(api.Id)

	return m
}
