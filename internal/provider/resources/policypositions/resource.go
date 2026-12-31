// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
)

const Label = "Policy Positions"

var (
	_ resource.Resource                   = (*Resource)(nil)
	_ resource.ResourceWithConfigure      = (*Resource)(nil)
	_ resource.ResourceWithImportState    = (*Resource)(nil)
	_ resource.ResourceWithValidateConfig = (*Resource)(nil)
	_ resource.ResourceWithModifyPlan     = (*Resource)(nil)
)

func NewResource() resource.Resource { return &Resource{} }

type Resource struct {
	client API
}

func (r *Resource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy_positions"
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

// The policy always exists, once per type, so the resource is only ever imported. Creating it would
// delete every live item the config leaves out without the plan showing them.
func (r *Resource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if !req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	var policyType types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("policy_type"), &policyType)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.AddError(cannotCreateSummary, cannotCreateDetail(policyType))
}

func (r *Resource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var policyType types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("policy_type"), &policyType)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.AddError(cannotCreateSummary, cannotCreateDetail(policyType))
}

const cannotCreateSummary = "prismabrowser_policy_positions cannot be created"

func cannotCreateDetail(policyType types.String) string {
	id := "<policy type>"
	if !policyType.IsNull() && !policyType.IsUnknown() {
		id = policyType.ValueString()
	}
	return fmt.Sprintf("The policy already exists, so its order can only be imported, and then managed. "+
		"Importing first makes the plan show every live rule and section the configuration leaves out, "+
		"before any of them is deleted. Add an import block next to the resource:\n\n"+
		"  import {\n    to = prismabrowser_policy_positions.<name>\n    id = %q\n  }\n\n"+
		"Declare one prismabrowser_policy_positions per policy type, and never import the same type twice: "+
		"two resources for one policy delete each other's rules.", id)
}

func (r *Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	state, ok := r.apply(ctx, plan, &resp.Diagnostics)
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *Resource) apply(ctx context.Context, plan Model, diags *diag.Diagnostics) (Model, bool) {
	policyType := plan.PolicyType.ValueString()

	live, err := r.client.ListOrder(ctx, policyType)
	if err != nil {
		core.Failed(diags, "reading", Label, policyType, err)
		return Model{}, false
	}

	_, sections := OutOfBand(plan.Items, live)
	for _, s := range sections {
		tflog.Info(ctx, "deleting out-of-band section", map[string]any{"id": s.Id, "name": s.Name})
		err := r.client.DeleteSection(ctx, policyType, s.Id)
		if err != nil && !errors.Is(err, client.ErrNotFound) {
			core.Failed(diags, "deleting out-of-band section", Label, s.Id, err)
			return Model{}, false
		}
	}

	// The deleted sections' rules are standalone now, so list again before choosing which rules to delete.
	if len(sections) > 0 {
		live, err = r.client.ListOrder(ctx, policyType)
		if err != nil {
			core.Failed(diags, "reading", Label, policyType, err)
			return Model{}, false
		}
	}

	rules, _ := OutOfBand(plan.Items, live)
	for _, rule := range rules {
		tflog.Info(ctx, "deleting out-of-band rule", map[string]any{"id": rule.Id, "name": rule.Name})
		err := r.client.DeleteRule(ctx, policyType, rule.Id)
		if err != nil && !errors.Is(err, client.ErrNotFound) {
			core.Failed(diags, "deleting out-of-band rule", Label, rule.Id, err)
			return Model{}, false
		}
	}

	if len(rules) > 0 {
		live, err = r.client.ListOrder(ctx, policyType)
		if err != nil {
			core.Failed(diags, "reading", Label, policyType, err)
			return Model{}, false
		}
	}

	body := BodyFromPlan(plan.Items, live)
	if !Converged(body, live) {
		if err := r.client.Put(ctx, policyType, body); err != nil {
			core.Failed(diags, "reordering", Label, policyType, err)
			return Model{}, false
		}

		live, err = r.client.ListOrder(ctx, policyType)
		if err != nil {
			core.StaleAfterUpdate(diags, Label, policyType, err)
			return Model{}, false
		}
	}

	return StateFromAPI(live, plan), true
}

func (r *Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var current Model
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	policyType := current.PolicyType.ValueString()
	live, err := r.client.ListOrder(ctx, policyType)
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, policyType, err)
		return
	}

	state := StateFromAPI(live, current)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// A no-op: removing the resource stops Terraform managing the order.
func (r *Resource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning("Policy deleted from state", "removed from state only, the live policy is unchanged")
}

// Empty items, so the Read that follows treats every live item as unknown and keeps the live order.
func (r *Resource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	policyType := req.ID
	if !slices.Contains(PolicyTypes, policyType) {
		resp.Diagnostics.AddError(
			"Unknown policy type",
			fmt.Sprintf("Import the policy type, one of %s. Got %q.\n\n  terraform import prismabrowser_policy_positions.example sign-in",
				strings.Join(PolicyTypes, ", "), policyType))
		return
	}

	state := Model{
		Id:         types.StringValue(policyType),
		PolicyType: types.StringValue(policyType),
		Items:      []ItemModel{},
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var items types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("items"), &items)...)
	if resp.Diagnostics.HasError() || items.IsNull() || items.IsUnknown() {
		return
	}

	var elements []ItemModel
	resp.Diagnostics.Append(items.ElementsAs(ctx, &elements, false)...)
	if resp.Diagnostics.HasError() {
		return
	}

	seen := map[string]int{}
	for i, it := range elements {
		if it.Id.IsNull() || it.Id.IsUnknown() {
			continue
		}
		id := it.Id.ValueString()
		if first, dup := seen[id]; dup {
			resp.Diagnostics.AddAttributeError(
				path.Root("items").AtListIndex(i).AtName("id"),
				"Duplicate item",
				fmt.Sprintf("%s is already listed at items[%d]. Each rule and section can appear once.", id, first))
			continue
		}
		seen[id] = i
	}
}
