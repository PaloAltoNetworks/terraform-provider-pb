// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_section"
)

func BodyFromPlan(_ context.Context, plan gen.CustomizationSectionModel, _ *diag.Diagnostics) Body {
	return Body{Name: plan.Name.ValueString()}
}
