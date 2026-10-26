// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Plan-time decisions ModifyPlan makes; see resource.go.
//
// There are no hold-at-prior-value helpers here, unlike the scaffold:
//   - description is plain Optional (schema.go), so a null plan must stay null.
//     Putting the prior value back would make removing it a silent no-op.
//   - classification has a Default, so its plan is never null.
//   - category is pinned with UseStateForUnknown in schema.go, which already
//     plans the prior value when the configuration leaves it out.

// serverDefaultCategory is what the API assigns when category is omitted on
// create. It is not an accepted value on write.
const serverDefaultCategory = "Uncategorized"

// validateCategoryRemoval rejects removing category once the application has
// one. The API cannot clear a category: it rejects "", null and "Uncategorized"
// alike, so without this check the removal would plan no change and leave the
// old category in place without saying so.
//
// Removing it means leaving it out of the configuration, or setting it to
// "Uncategorized": body.go omits that value (the API rejects it on write), so it
// would also keep the old category.
//
// An application that never had a category reads back "Uncategorized"; leaving
// category out of its configuration is not a removal and passes.
//
// Call it only when the plan and state are both non-null. On destroy the
// configuration is null, so this would block it; ModifyPlan returns early then.
func validateCategoryRemoval(config, state types.String, diags *diag.Diagnostics) {
	if config.IsUnknown() || state.IsNull() || state.IsUnknown() {
		return
	}
	removing := config.IsNull() || strings.EqualFold(config.ValueString(), serverDefaultCategory)
	if !removing || strings.EqualFold(state.ValueString(), serverDefaultCategory) {
		return
	}
	diags.AddAttributeError(path.Root("category"), "Category cannot be removed",
		fmt.Sprintf("The API cannot clear a category once it is set, and this application now has category %q "+
			"(it may have been set outside Terraform). Set category in the configuration to match, or replace "+
			"the resource (terraform apply -replace) to recreate it without one.", state.ValueString()))
}
