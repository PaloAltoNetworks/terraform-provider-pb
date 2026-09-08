// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

// NewResource turns a Definition into the constructor the provider registers.
//
//	func NewSignInRuleResource() resource.Resource {
//	    return core.NewResource[gen.SignInRuleModel](definition{})()
//	}
func NewResource[Model, Body, Response any](def Definition[Model, Body, Response]) func() resource.Resource {
	return func() resource.Resource {
		return &resourceEngine[Model, Body, Response]{def: def}
	}
}

type resourceEngine[Model, Body, Response any] struct {
	def Definition[Model, Body, Response]
	api API[Body, Response]
}

var (
	_ resource.Resource                = (*resourceEngine[any, any, any])(nil)
	_ resource.ResourceWithConfigure   = (*resourceEngine[any, any, any])(nil)
	_ resource.ResourceWithImportState = (*resourceEngine[any, any, any])(nil)
	_ resource.ResourceWithModifyPlan  = (*resourceEngine[any, any, any])(nil)
)

func (e *resourceEngine[M, B, R]) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + e.def.Meta().Name
}

func (e *resourceEngine[M, B, R]) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = e.def.Schema(ctx)
}

func (e *resourceEngine[M, B, R]) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return // provider not yet configured
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T. This is a provider bug.", req.ProviderData),
		)
		return
	}
	e.api = e.def.API(c)
}

// ModifyPlan delegates to the definition when it opts in, and does nothing
// otherwise. Declaring it unconditionally keeps one engine type rather than a
// variant per optional interface.
func (e *resourceEngine[M, B, R]) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if pm, ok := e.def.(DefinitionWithPlanModifier); ok {
		pm.ModifyPlan(ctx, req, resp)
	}
}

func (e *resourceEngine[M, B, R]) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	label := e.def.Meta().Label

	var plan M
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := e.def.BodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id, err := e.api.Create(ctx, body)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error creating "+label,
			fmt.Sprintf("creating %s: %s", label, err),
		)
		return
	}

	// Everything past this point runs after a successful write. An error here
	// leaves a live object with no state entry, so the message has to say so —
	// otherwise the practitioner deletes the state file to "start clean" and
	// makes the orphan permanent. See KNOWN_ISSUES.md #10.
	api, err := e.api.Read(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading "+label+" after create",
			fmt.Sprintf("The %s was created with id %q but could not be read back: %s\n\n"+
				"It exists in the tenant and is not tracked in state. Import it with "+
				"`terraform import <address> %s` rather than re-applying, which would create a duplicate.",
				label, id, err, id),
		)
		return
	}

	state := e.def.StateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	e.checkNoUnknowns(ctx, resp.State.Raw, "create", &resp.Diagnostics)
}

func (e *resourceEngine[M, B, R]) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	label := e.def.Meta().Label

	var prior M
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := e.def.ID(prior)
	api, err := e.api.Read(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		tflog.Warn(ctx, "resource not found, removing from state", map[string]any{
			"resource": e.def.Meta().Name, "id": id,
		})
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading "+label,
			fmt.Sprintf("reading %s (%s): %s", label, id, err),
		)
		return
	}

	state := e.def.StateFromAPI(ctx, api, prior, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (e *resourceEngine[M, B, R]) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	label := e.def.Meta().Label

	var plan, prior M
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := e.def.BodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// The id comes from prior state: it is Computed, so the plan may carry it as
	// unknown, and it is not something an update can change.
	id := e.def.ID(prior)
	if err := e.api.Update(ctx, id, body); err != nil {
		resp.Diagnostics.AddError(
			"Error updating "+label,
			fmt.Sprintf("updating %s (%s): %s", label, id, err),
		)
		return
	}

	api, err := e.api.Read(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading "+label+" after update",
			fmt.Sprintf("The %s (%s) was updated but could not be read back: %s\n\n"+
				"The write succeeded; state may now be stale. Run `terraform refresh` before re-applying.",
				label, id, err),
		)
		return
	}

	state := e.def.StateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	e.checkNoUnknowns(ctx, resp.State.Raw, "update", &resp.Diagnostics)
}

func (e *resourceEngine[M, B, R]) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	label := e.def.Meta().Label

	var state M
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := e.def.ID(state)
	err := e.api.Delete(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		return // already gone: the desired end state
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error deleting "+label,
			fmt.Sprintf("deleting %s (%s): %s", label, id, err),
		)
	}
}

func (e *resourceEngine[M, B, R]) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	attribute := "id"
	if o, ok := e.def.(DefinitionWithIDAttribute); ok {
		attribute = o.IDAttribute()
	}
	resource.ImportStatePassthroughID(ctx, path.Root(attribute), req, resp)
}
