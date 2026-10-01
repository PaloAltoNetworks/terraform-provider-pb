// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// The helpers below hold an attribute at the value it already has when the plan
// says nothing about it. ModifyPlan calls them; see resource.go.
//
// One was written for every Optional+Computed attribute in the generated
// schema. Computed-only attributes were deliberately skipped: the server owns
// those outright, and pinning one plans a stale value the apply contradicts.
//
// TODO: two passes over this file.
//
//  1. Delete the helper for any attribute you make clearable in schema.go.
//     core.Optional strips Computed so that a null means null — and this helper
//     would put the prior value straight back.
//  2. Rewrite the body for any attribute the API does not store verbatim. If it
//     fills in a default or normalises the value, work that out here, or the
//     plan disagrees with the state every single run.

func getAuthenticationStatePlan(plan, state types.String) types.String {
	if plan.IsUnknown() || plan.IsNull() {
		return state
	}
	return plan
}

func getDescriptionPlan(plan, state types.String) types.String {
	if plan.IsUnknown() || plan.IsNull() {
		return state
	}
	return plan
}

func getScopePlan(plan, state gen.ScopeValue) gen.ScopeValue {
	if plan.IsUnknown() || plan.IsNull() {
		return state
	}
	return plan
}
