// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

// Helpers for the CRUD methods in a resource package.
//
// Each resource writes its own Create/Read/Update/Delete, because that is where
// resource-specific handling belongs — an extra call, a waiter, a log line, a
// check the API cannot make. What lives here is only the part that must not vary
// between resources: the wording of a diagnostic, and the two checks that are
// easy to leave out and expensive to get wrong.

// HTTPClient extracts the configured client in Configure.
//
//	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
//	if !ok {
//	    return
//	}
//	r.client = API{http: c}
//
// A nil ProviderData is not an error: the framework calls Configure before the
// provider is configured, and again afterwards.
//
// The client type is a parameter rather than a named one so that core does not
// import the client package. core is a library about the plugin framework; what
// this provider talks HTTP to is not its business.
func HTTPClient[T any](providerData any, diags *diag.Diagnostics) (T, bool) {
	var zero T
	if providerData == nil {
		return zero, false
	}
	c, ok := providerData.(T)
	if !ok {
		diags.AddError(
			"Unexpected Configure Type",
			fmt.Sprintf("Expected %T, got: %T. This is a provider bug.", zero, providerData),
		)
		return zero, false
	}
	return c, true
}

// Failed adds the standard diagnostic for a failed API call.
//
//	if err != nil {
//	    core.Failed(&resp.Diagnostics, "creating", Label, id, err)
//	    return
//	}
func Failed(diags *diag.Diagnostics, verb, label, id string, err error) {
	summary := strings.ToUpper(verb[:1]) + verb[1:] + " " + label + " failed"
	if id == "" {
		diags.AddError(summary, fmt.Sprintf("%s %s: %s", verb, label, err))
		return
	}
	diags.AddError(summary, fmt.Sprintf("%s %s (%s): %s", verb, label, id, err))
}

// OrphanedAfterCreate is the diagnostic for a create that succeeded and a
// read-back that did not.
//
// It has its own helper because the wording matters: the object exists and the
// state entry does not, and a practitioner who reads a plain "error reading"
// deletes the state file to start clean, which makes the orphan permanent.
// Leaving a value unknown after apply fails the apply.
func OrphanedAfterCreate(diags *diag.Diagnostics, label, id string, err error) {
	diags.AddError(
		"Created "+label+" but could not read it back",
		fmt.Sprintf("The %s was created with id %q and then could not be read: %s\n\n"+
			"It exists in the tenant and is not tracked in state. Import it rather than "+
			"re-applying, which would create a duplicate:\n\n"+
			"    terraform import <address> %s",
			label, id, err, id),
	)
}

// StaleAfterUpdate is the diagnostic for an update that succeeded and a
// read-back that did not. The write landed, so state is stale rather than wrong.
func StaleAfterUpdate(diags *diag.Diagnostics, label, id string, err error) {
	diags.AddError(
		"Updated "+label+" but could not read it back",
		fmt.Sprintf("The %s (%s) was updated and then could not be read: %s\n\n"+
			"The write succeeded, so state is stale rather than wrong. Run "+
			"`terraform refresh` before applying again.", label, id, err),
	)
}

// DropFromState removes a resource that no longer exists, so the next plan
// proposes recreating it instead of failing.
func DropFromState(ctx context.Context, state *tfsdk.State, label, id string) {
	tflog.Warn(ctx, "resource not found, removing from state", map[string]any{
		"resource": label, "id": id,
	})
	state.RemoveResource(ctx)
}

// SetState writes the model to state and then checks that nothing is left
// unknown.
//
// Terraform core rejects an unknown value after apply on its own, but as
// "Provider returned invalid result object after apply" with no indication of
// which attribute is at fault — and it rejects it after the write has already
// succeeded. Naming the attribute here turns that into a bug report.
//
// Pass op as "create" or "update". On Read there is nothing to check, so use
// state.Set directly.
func SetState(ctx context.Context, state *tfsdk.State, model any, label, op string, diags *diag.Diagnostics) {
	diags.Append(state.Set(ctx, model)...)
	if diags.HasError() {
		return
	}

	unknown := unknownPaths(state.Raw)
	if len(unknown) == 0 {
		return
	}

	diags.AddError(
		"Provider bug: unknown values after "+op,
		"These attributes of "+label+" were still unknown after "+op+":\n\n"+
			"  "+strings.Join(unknown, "\n  ")+"\n\n"+
			"Terraform requires every value to be known once an apply completes. "+
			"StateFromAPI must assign each of them — from the response, or from the "+
			"planned value where the API does not return the attribute.\n\n"+
			"The write itself succeeded; the object exists in the tenant.",
	)
}

func unknownPaths(raw tftypes.Value) []string {
	var found []string
	err := tftypes.Walk(raw, func(p *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		if v.IsKnown() {
			return true, nil // descend
		}
		found = append(found, attributePathString(p))
		return false, nil // an unknown container has nothing known beneath it
	})
	if err != nil {
		return nil // let core report whatever it finds
	}
	return found
}

// attributePathString renders a tftypes path as the dotted name a practitioner
// sees in a plan.
func attributePathString(p *tftypes.AttributePath) string {
	if p == nil || len(p.Steps()) == 0 {
		return "(root)"
	}
	var b strings.Builder
	for _, step := range p.Steps() {
		switch s := step.(type) {
		case tftypes.AttributeName:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(string(s))
		case tftypes.ElementKeyString:
			b.WriteString(`["` + string(s) + `"]`)
		case tftypes.ElementKeyInt:
			b.WriteString("[" + strconv.FormatInt(int64(s), 10) + "]")
		case tftypes.ElementKeyValue:
			b.WriteString("[*]")
		}
	}
	return b.String()
}
