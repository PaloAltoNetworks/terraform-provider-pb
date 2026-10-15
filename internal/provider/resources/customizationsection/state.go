// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_section"
)

// Assigned unconditionally: preferring what Terraform holds would hide a
// rename made in the dashboard.
func StateFromAPI(_ context.Context, api Response, current gen.CustomizationSectionModel, _ *diag.Diagnostics) gen.CustomizationSectionModel {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)

	return m
}
