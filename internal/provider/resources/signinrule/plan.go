// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func getPositioningPlan(plan, state gen.PositioningValue) gen.PositioningValue {
	if plan.IsUnknown() || plan.IsNull() {
		return state
	}
	return plan
}

func getPriorityPlan(plan, state types.Int64) types.Int64 {
	if plan.IsUnknown() || plan.IsNull() {
		return state
	}
	return plan
}

// getScopePlan keeps the prior scope when nothing is configured, and otherwise
// hands the planned one to shared.ScopeToPlan.
//
// The detour through ObjectValue is the same one BodyFromPlan and StateFromAPI
// take: gen.ScopeValue is this resource's own generated type, so the shared
// conversion works in schema-declared attribute types instead.
func getScopePlan(ctx context.Context, plan, state gen.ScopeValue, diags *diag.Diagnostics) gen.ScopeValue {
	if plan.IsUnknown() || plan.IsNull() {
		return state
	}

	obj, d := plan.ToObjectValue(ctx)
	diags.Append(d...)
	if diags.HasError() {
		return plan
	}

	attrTypes := gen.ScopeValue{}.AttributeTypes(ctx)
	scope, d := gen.NewScopeValue(attrTypes, shared.ScopeToPlan(obj, attrTypes, diags).Attributes())
	diags.Append(d...)
	return scope
}

func getSectionPlan(plan, state gen.SectionValue) gen.SectionValue {
	if plan.IsUnknown() || plan.IsNull() {
		return state
	}
	return plan
}
