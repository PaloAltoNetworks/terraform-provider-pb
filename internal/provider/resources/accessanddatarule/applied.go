// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// The two records an apply leaves in private state (core.AppliedConfigKey and core.AppliedReadKey)
// let a plan and a refresh skip the dry run for a rule that has not changed. See the README.

// fingerprint is the part of a GET that state is made from. Priority and section are not in the
// schema, but they change whenever another rule is inserted or moved, and hashing them would give
// every rule below it a refresh dry run for nothing. A field added to Response later is included
// until it is listed here, which costs a dry run and never skips one that is needed.
func (r Response) fingerprint() Response {
	r.Priority = 0
	r.Section = nil
	return r
}

// recordApplied keeps what this apply wrote: the request the configuration asks for, and the GET
// that state was written from. It runs after a write that succeeded, so a failure to record is a
// warning (core.RecordHash).
func recordApplied(ctx context.Context, private core.PrivateSetter, config tfsdk.Config, read Response, diags *diag.Diagnostics) {
	var model gen.AccessAndDataRuleModel
	var bodyDiags diag.Diagnostics
	bodyDiags.Append(config.Get(ctx, &model)...)
	body := BodyFromPlan(ctx, model, &bodyDiags)
	if bodyDiags.HasError() {
		diags.AddWarning("Could not record the applied rule", "The next plan makes an extra dry run. "+bodyDiags.Errors()[0].Detail())
		return
	}
	diags.Append(core.RecordHash(ctx, private, core.AppliedConfigKey, body)...)
	diags.Append(core.RecordHash(ctx, private, core.AppliedReadKey, read.fingerprint())...)
}
