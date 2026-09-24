// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinsection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_section"
)

// name is the only settable attribute: id and priority are server-owned, and
// positioning is ignored in generator_config.yml.
func BodyFromPlan(_ context.Context, plan gen.SignInSectionModel, _ *diag.Diagnostics) Body {
	return Body{Name: plan.Name.ValueString()}
}
