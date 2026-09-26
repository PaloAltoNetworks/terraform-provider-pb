// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// Returns ok=false with diagnostics already appended when the declared list
// cannot be applied. A declared section differing from the live one is not an
// error: the move carries sectionId.
func BodyFromPlan(_ context.Context, plan Model, live []PolicyItem, diags *diag.Diagnostics) (Body, bool) {
	declared := Items(plan.Positions)

	if err := Validate(declared); err != nil {
		diags.AddAttributeError(positionsPath(), "Invalid positions list", err.Error())
		return Body{}, false
	}

	if missing := MissingFromLive(declared, live); len(missing) > 0 {
		diags.AddAttributeError(positionsPath(),
			"Declared item does not exist",
			"These ids are listed in positions but are not in the live "+plan.PolicyType.ValueString()+
				" policy:\n  "+join(missing)+
				"\n\nThis resource orders rules and sections that already exist; it does not create them. "+
				"Create the rule first, or remove the id from positions.")
		return Body{}, false
	}

	moves, err := Compute(declared, live)
	if err != nil {
		diags.AddAttributeError(positionsPath(), "Too many moves", err.Error())
		return Body{}, false
	}
	return Body{Moves: moves}, true
}
