// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

// Helpers for the CRUD methods in a resource package.
//
// Each resource writes its own Create/Read/Update/Delete, because that is where
// resource-specific handling belongs — an extra call, a waiter, a log line, a
// check the API cannot make. What lives here is only the part that must not vary
// between resources: the wording of a diagnostic, and the handling that is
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
