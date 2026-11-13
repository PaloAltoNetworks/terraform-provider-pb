// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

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

// recordRefresh keeps the records in step with what a refresh just decided. before and after are the
// state going in and the state coming out.
//
//   - The state changed: the rule differs from what the last apply wrote, whether someone changed it
//     outside Terraform or an import filled the state in. The request the configuration asked for
//     then no longer describes the rule, so the config record goes and the next plan dry-runs. An
//     import also records the GET it was filled from. Otherwise the read record stays as it was, and
//     the next refresh looks again until an apply writes both. A refresh whose dry run failed takes
//     the GET as it is, which also changes the state, so it lands here and records no read.
//   - The state is unchanged: this GET is the one the state was written from.
func recordRefresh(ctx context.Context, private core.PrivateState, keys appliedKeys, importing bool, before, after tftypes.Value, fingerprint Response, diags *diag.Diagnostics) {
	if after.Equal(before) {
		diags.Append(core.RecordHash(ctx, private, keys.read, fingerprint)...)
		return
	}
	diags.Append(core.ForgetHash(ctx, private, keys.config)...)
	if importing {
		diags.Append(core.RecordHash(ctx, private, keys.read, fingerprint)...)
	}
}

// appliedKeys are the private-state keys of one rule's two records. The rule resource has one rule and
// uses the keys of core; a container has many and gives each its own (inlineKeys).
type appliedKeys struct{ config, read string }

var resourceKeys = appliedKeys{config: core.AppliedConfigKey, read: core.AppliedReadKey}

func inlineKeys(name string) appliedKeys {
	return appliedKeys{config: core.AppliedKey(core.AppliedConfigKey, name), read: core.AppliedKey(core.AppliedReadKey, name)}
}
