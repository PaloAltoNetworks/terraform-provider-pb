// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_section"
)

// name is the only settable attribute: id and priority are server-owned, and
// positioning is ignored in generator_config.yml.
func BodyFromPlan(_ context.Context, plan gen.AccessAndDataSectionModel, _ *diag.Diagnostics) Body {
	return Body{Name: plan.Name.ValueString()}
}
