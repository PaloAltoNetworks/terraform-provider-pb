// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// Hold an Optional+Computed attribute at its prior value when the plan says
// nothing about it. Computed-only attributes are skipped: the server owns those,
// and pinning one plans a value the apply contradicts.
//
// TODO: delete the helper for any attribute made clearable in schema.go
// (core.Optional strips Computed, and this would put the old value back), and
// rewrite the body for any attribute the API normalises rather than stores.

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
