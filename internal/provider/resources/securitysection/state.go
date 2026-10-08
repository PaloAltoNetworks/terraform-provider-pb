// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securitysection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_section"
)

// Every attribute is assigned unconditionally. Preferring the value Terraform
// already holds would hide a rename made in the dashboard.
func StateFromAPI(_ context.Context, api Response, current gen.SecuritySectionModel, _ *diag.Diagnostics) gen.SecuritySectionModel {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.Priority = types.Int64Value(api.Priority)

	return m
}
