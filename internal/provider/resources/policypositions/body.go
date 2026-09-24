// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// BodyFromPlan turns the planned order into the PATCH payload, validating
// against the live policy first.
//
// It reads the plan rather than the config, like every other resource here, but
// for this one they are the same: every attribute that reaches the payload is
// Required, so there are no defaults or plan-modifier results to pick up.
//
// Returns ok=false with diagnostics already appended when the declared list
// cannot be applied. The checks run in order of how much they cost to explain,
// so the practitioner sees the most specific problem rather than the first one
// the API would have hit.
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

	if bad := MembershipMismatches(declared, live); len(bad) > 0 {
		diags.AddAttributeError(positionsPath(),
			"Declared section does not match the live section",
			"These rules are in a different section than declared:\n  "+join(bad)+
				"\n\nThis resource manages order, not section membership. Change the rule's section on the "+
				"rule resource, then update section_id here to match.")
		return Body{}, false
	}

	moves, err := Compute(declared)
	if err != nil {
		diags.AddAttributeError(positionsPath(), "Too many moves", err.Error())
		return Body{}, false
	}
	return Body{Moves: moves}, true
}
