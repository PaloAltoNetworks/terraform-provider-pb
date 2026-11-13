// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// dryRunEnabled is true when the configuration can be sent to the server's dry run. A configuration
// that still holds unknown values cannot be, so its computed values stay unknown until Terraform
// plans again during apply, when they are known.
func (r *Resource) dryRunEnabled(req resource.ModifyPlanRequest) bool {
	return r.client.http != nil && req.Config.Raw.IsFullyKnown()
}

// modifyPlan plans from the server's dry run, unless the rule has not changed since the last apply.
func (r *Resource) modifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse, private core.PrivateGetter) {
	if req.Plan.Raw.IsNull() || !r.dryRunEnabled(req) {
		return
	}

	var config, plan gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The body is built from the config, not the plan: the plan carries prior state for unset
	// attributes, which would mean "keep" where a full replace means "reset to the default".
	body := BodyFromPlan(ctx, config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	if unchangedSinceApply(ctx, req, private, body) {
		return
	}
	r.resolvePlanWithDryRun(ctx, req, resp, plan, body)
}

// unchangedSinceApply is true when the dry run would only repeat the answer the last apply got: the
// request the configuration asks for is the one the last apply wrote, and the plan is the state. A
// plan that equals the state is a plan of a rule that exists, so a create never skips.
//
// The plan alone cannot tell: a removed line changes the request while the plan stays equal to the
// state, because Terraform proposes the prior value for it. A record is missing after an import, and
// Read deletes it when the rule changed outside Terraform, so both dry-run.
//
// The plan differs from the state when a configured value changed outside Terraform, and when a plan
// runs without a refresh (terraform plan -refresh=false).
func unchangedSinceApply(ctx context.Context, req resource.ModifyPlanRequest, private core.PrivateGetter, body Body) bool {
	return core.HashMatches(ctx, private, core.AppliedConfigKey, body) && req.Plan.Raw.Equal(req.State.Raw)
}

// resolvePlanWithDryRun sends the request to the server's dry run and writes the resolved values
// into every Computed attribute the configuration left null.
func (r *Resource) resolvePlanWithDryRun(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse, plan gen.AccessAndDataRuleModel, body Body) {
	creating := req.State.Raw.IsNull()
	id := ""
	var api Response
	var err error
	if creating {
		api, err = r.client.DryRunCreate(ctx, body)
	} else {
		var state gen.AccessAndDataRuleModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
		id = state.Id.ValueString()
		api, err = r.client.DryRunUpdate(ctx, id, body)
	}
	// The rule was deleted outside Terraform and the plan runs without a refresh. There is nothing
	// to resolve against; the plan stays as Terraform proposed it, as it did before the dry run.
	if errors.Is(err, client.ErrNotFound) {
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "dry-running", Label, id, err)
		return
	}

	resolved := StateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if creating {
		resolved.Id = types.StringUnknown()
	}

	raw, diags := core.ResolvedRaw(ctx, resp.Plan, &resolved)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	core.MergeResolved(ctx, req.Config, &resp.Plan, raw, &resp.Diagnostics)
}
