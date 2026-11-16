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

// resolvePlanWithDryRun sends the configuration to the server's dry run and writes the resolved
// values into every Computed attribute the configuration left null. The body is built from the
// config, not the plan: the plan carries prior state for unset attributes, which would mean
// "keep" where a full replace means "reset to the default".
func (r *Resource) resolvePlanWithDryRun(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var config, plan gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := BodyFromPlan(ctx, config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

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
		// The server rejecting the rule fails the plan with its message.
		if client.IsRejection(err) {
			core.Failed(&resp.Diagnostics, "dry-running", Label, id, err)
			return
		}
		// The dry run could not run: keep the plan as proposed, as Read does on refresh.
		resp.Diagnostics.AddWarning("Could not resolve the plan with the server's dry run",
			"Computed values stay unknown until apply. "+err.Error())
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
