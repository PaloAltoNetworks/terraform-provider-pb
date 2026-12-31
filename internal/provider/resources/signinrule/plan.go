// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_sign_in_rule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
	"github.com/hashicorp/terraform-plugin-framework/diag"
)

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
