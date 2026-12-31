// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

// Label names the resource in diagnostics.
const Label = "Access-and-Data Section"

var (
	_ resource.Resource                = (*Resource)(nil)
	_ resource.ResourceWithConfigure   = (*Resource)(nil)
	_ resource.ResourceWithImportState = (*Resource)(nil)
)

func NewResource() resource.Resource { return &Resource{} }

type Resource struct {
	client API
}

func (r *Resource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_and_data_section"
}

func (r *Resource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = Schema(ctx)
}

func (r *Resource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
	if !ok {
		return
	}
	r.client = API{http: c}
}

func (r *Resource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := BodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id, err := r.client.Create(ctx, body)
	if err != nil {
		core.Failed(&resp.Diagnostics, "creating", Label, plan.Name.ValueString(), err)
		return
	}

	if !r.order(ctx, id, plan.Items, nil, &resp.Diagnostics) {
		// Saved so the section is not orphaned; the error taints it.
		orphan := Model{Id: types.StringValue(id), Name: plan.Name, Items: []ItemModel{}}
		resp.Diagnostics.Append(resp.State.Set(ctx, &orphan)...)
		return
	}

	api, err := r.client.Read(ctx, id)
	if err != nil {
		core.OrphanedAfterCreate(&resp.Diagnostics, Label, id, err)
		return
	}
	live, err := r.client.RulesInSection(ctx, id)
	if err != nil {
		core.OrphanedAfterCreate(&resp.Diagnostics, Label, id, err)
		return
	}

	state := StateFromAPI(ctx, api, onlyListed(live, plan.Items), plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)

	listed := []string{}
	for _, it := range plan.Items {
		listed = append(listed, it.Id.ValueString())
	}
	resp.Diagnostics.Append(setListed(ctx, resp.Private, listed)...)
}

func (r *Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var current Model
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := current.Id.ValueString()
	api, err := r.client.Read(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		core.DropFromState(ctx, &resp.State, Label, id)
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, id, err)
		return
	}
	live, err := r.client.RulesInSection(ctx, id)
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, id, err)
		return
	}

	state := StateFromAPI(ctx, api, live, current, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)

	raw, d := req.Private.GetKey(ctx, listedKey)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	if ids, ok := SeedListed(raw, live); ok {
		resp.Diagnostics.Append(setListed(ctx, resp.Private, ids)...)
	}
}

func (r *Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, current Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := BodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// The id comes from prior state: it is Computed, so the plan may carry it as
	// unknown, and an update cannot change it.
	id := current.Id.ValueString()
	if err := r.client.Update(ctx, id, body); err != nil {
		core.Failed(&resp.Diagnostics, "updating", Label, id, err)
		return
	}

	var listedBefore []string
	raw, d := req.Private.GetKey(ctx, listedKey)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	if raw != nil {
		if err := json.Unmarshal(raw, &listedBefore); err != nil {
			resp.Diagnostics.AddError("Reading private state", err.Error())
			return
		}
	}
	if !r.order(ctx, id, plan.Items, listedBefore, &resp.Diagnostics) {
		return
	}

	api, err := r.client.Read(ctx, id)
	if err != nil {
		core.StaleAfterUpdate(&resp.Diagnostics, Label, id, err)
		return
	}
	live, err := r.client.RulesInSection(ctx, id)
	if err != nil {
		core.StaleAfterUpdate(&resp.Diagnostics, Label, id, err)
		return
	}

	state := StateFromAPI(ctx, api, onlyListed(live, plan.Items), plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)

	listed := []string{}
	for _, it := range plan.Items {
		listed = append(listed, it.Id.ValueString())
	}
	resp.Diagnostics.Append(setListed(ctx, resp.Private, listed)...)
}

// order deletes the section's out-of-band rules and puts the rest in the order items lists them.
func (r *Resource) order(ctx context.Context, id string, items []ItemModel, listedBefore []string, diags *diag.Diagnostics) bool {
	live, err := r.client.RulesInSection(ctx, id)
	if err != nil {
		core.Failed(diags, "reading", Label, id, err)
		return false
	}

	body, outOfBand := PositionsFromPlan(items, listedBefore, live)
	for _, rule := range outOfBand {
		tflog.Info(ctx, "deleting out-of-band rule", map[string]any{"section": id, "id": rule.Id, "name": rule.Name})
		err := r.client.DeleteRule(ctx, rule.Id)
		if err != nil && !errors.Is(err, client.ErrNotFound) {
			core.Failed(diags, "deleting out-of-band rule", Label, rule.Id, err)
			return false
		}
	}

	if len(outOfBand) > 0 {
		live, err = r.client.RulesInSection(ctx, id)
		if err != nil {
			core.Failed(diags, "reading", Label, id, err)
			return false
		}
	}

	if len(body.Positions) == 0 || Converged(body, live) {
		return true
	}
	if err := r.client.PutPositions(ctx, id, body); err != nil {
		core.Failed(diags, "reordering", Label, id, err)
		return false
	}
	return true
}

// Kept in private state because prior state cannot tell what the configuration listed; Read also seeds it when absent.
const listedKey = "listed"

// privateSetter is the part of the framework's private state that setListed needs.
type privateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

func setListed(ctx context.Context, priv privateSetter, ids []string) diag.Diagnostics {
	listedJSON, err := json.Marshal(ids)
	if err != nil {
		var d diag.Diagnostics
		d.AddError("Writing private state", err.Error())
		return d
	}
	return priv.SetKey(ctx, listedKey, listedJSON)
}

// A rule this apply stopped listing can still be in the section, waiting for
// the resource that lists it now; state must match the plan, so it is left out.
func onlyListed(live []PolicyItem, items []ItemModel) []PolicyItem {
	listed := map[string]bool{}
	for _, it := range items {
		listed[it.Id.ValueString()] = true
	}
	var out []PolicyItem
	for _, l := range live {
		if listed[l.Id] {
			out = append(out, l)
		}
	}
	return out
}

func (r *Resource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var current Model
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := current.Id.ValueString()
	err := r.client.Delete(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		return // already gone: the desired end state
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "deleting", Label, id, err)
	}
}

func (r *Resource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// Nothing to ignore when items[].name references each rule's name, which is what an import reads.
func ImportIgnores() []string { return nil }
