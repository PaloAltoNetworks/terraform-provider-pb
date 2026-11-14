// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// name is the only settable attribute of the section itself: id and priority are server-owned, and
// positioning is added on create only.
func BodyFromPlan(_ context.Context, plan Model, _ *diag.Diagnostics) Body {
	return Body{Name: plan.Name.ValueString()}
}
