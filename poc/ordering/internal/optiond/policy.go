// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
)

var (
	_ resource.ResourceWithConfigure      = &policyResource{}
	_ resource.ResourceWithModifyPlan     = &policyResource{}
	_ resource.ResourceWithValidateConfig = &policyResource{}
	_ resource.ResourceWithImportState    = &policyResource{}
)

type policyResource struct{ client *mockapi.Client }

func NewPolicyResource() resource.Resource { return &policyResource{} }

type policyModel struct {
	ID         types.String `tfsdk:"id"`
	Policy     types.String `tfsdk:"policy"`
	Items      types.List   `tfsdk:"items"`
	Placements types.Map    `tfsdk:"placements"`
	Unlisted   types.Map    `tfsdk:"unlisted"`
}

func (r *policyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy_d"
}

func (r *policyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option D: a whole policy, its rules and sections with their positions, all written inline. " +
			"One per policy, and only with the provider's `management = \"policy\"`. It owns everything in the policy: an " +
			"item there that it does not list is deleted.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"policy": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"items": itemsOfPolicy("The policy's top level, in position order. Each item holds exactly one of `rule` and " +
				"`section` (a section holds its rules in `rules`). The positions set the order, and the plan fails if the " +
				"items are not written in position order. Write-only: the plan shows `placements`."),
			"placements": placementsAttr(),
			"unlisted":   unlistedAttr(),
		},
	}
}

func (r *policyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configure(req.ProviderData, &resp.Diagnostics)
}

func (r *policyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg policyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(validateItems(cfg.Items)...)
}

func (m policyModel) display() string {
	return fmt.Sprintf("orderpoc_policy_d %q", m.Policy.ValueString())
}

// owner tells two policy resources of one policy apart by what they list; a
// re-plan of the same resource lists the same.
func (m policyModel) owner(els []element) claimant {
	var names []string
	for _, e := range els {
		name, _ := e.itemName()
		names = append(names, e.which+":"+name)
	}
	sort.Strings(names)
	return claimant{key: "policy:" + m.Policy.ValueString() + ":" + strings.Join(names, ","), display: m.display()}
}

func (r *policyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	requirePositions(r.client, &resp.Diagnostics)
	var plan, state policyModel
	var items types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("items"), &items)...)
	if resp.Diagnostics.HasError() || items.IsUnknown() || r.client == nil {
		return
	}
	reg := regFor(r.client)
	if reg.management() == ManageSections {
		resp.Diagnostics.AddError("Policy resource not allowed",
			fmt.Sprintf("The provider is set to management = %q, which manages sections only. Remove %s, or set "+
				"management = %q to manage the whole policy.", ManageSections, plan.display(), ManagePolicy))
		return
	}
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	els := elements(items)
	nodes, complete := buildNodes(els, "", indexPlacements(state.Placements).carry)

	if other := reg.registerPolicy(plan.Policy.ValueString(), plan.owner(els)); other != "" {
		resp.Diagnostics.AddError("Two policy resources for one policy",
			fmt.Sprintf("Policy %q has more than one orderpoc_policy_d. A policy has exactly one: merge their items.",
				plan.Policy.ValueString()))
	}
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(warnStrays(strays(state.Unlisted, idsOf(nodes)), state.display())...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.ID.IsUnknown() {
		plan.ID = plan.Policy
	}
	// After this apply the policy holds exactly what it lists: strays are
	// deleted.
	plan.Placements = placementsOf(nodes, complete)
	plan.Unlisted = emptyMap()
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func (r *policyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan policyModel
	var items types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("items"), &items)...)
	if resp.Diagnostics.HasError() {
		return
	}
	nodes, err := r.apply(plan, items, policyModel{})
	if err != nil {
		// Nothing is saved, so what this apply created would be created again
		// by the next one: remove it now.
		_ = deleteContents(r.client, plan.Policy.ValueString(), "", ownedBy(nodes).placed)
		resp.Diagnostics.AddError("Placing the policy", err.Error())
		return
	}
	// Every id is known now, including those unknown in the plan.
	plan.Placements = placementsOf(nodes, true)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *policyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state policyModel
	var items types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("items"), &items)...)
	if resp.Diagnostics.HasError() {
		return
	}
	nodes, err := r.apply(plan, items, state)
	if err != nil {
		resp.Diagnostics.AddError("Placing the policy", err.Error())
		return
	}
	plan.Placements = placementsOf(nodes, true)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// apply deletes what the policy no longer lists, creates and updates what it
// lists, and places every item. prior is the state before this apply (empty on
// create).
func (r *policyResource) apply(plan policyModel, items types.List, prior policyModel) ([]node, error) {
	// The plan already carried the ids of existing items; new ones are unknown.
	nodes, _ := buildNodes(elements(items), "", indexPlacements(plan.Placements).carry)
	var gone map[string]string
	if !prior.Unlisted.IsNull() {
		gone = strays(prior.Unlisted, idsOf(nodes))
	}
	return applyTree(r.client, plan.Policy.ValueString(), "", plan.display(), nodes, indexPlacements(prior.Placements), gone)
}

func (r *policyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := r.readTop(state.Policy.ValueString(), state.Placements)
	if err != nil {
		resp.Diagnostics.AddError("Reading policy", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &got)...)
}

func (r *policyResource) readTop(policy string, prior types.Map) (policyModel, error) {
	layout, err := policytree.ReadLayout(r.client, policy)
	if err != nil {
		return policyModel{}, err
	}
	m := policyModel{ID: types.StringValue(policy), Policy: types.StringValue(policy), Items: types.ListNull(policyItemType)}
	m.Placements, m.Unlisted, err = fromLive(r.client, layout, "", policy, prior)
	return m, err
}

// Delete deletes what the policy owns: everything it placed, and the items it
// found that it does not list.
func (r *policyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := deleteContents(r.client, state.Policy.ValueString(), "", ownedIDs(state.Placements, state.Unlisted)); err != nil {
		resp.Diagnostics.AddError("Deleting the policy's items", err.Error())
	}
}

// ImportState takes the policy name; every item in it is placed, with its
// content, so the configuration that writes them takes them over by name.
func (r *policyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID == "" {
		resp.Diagnostics.AddAttributeError(path.Root("policy"), "Invalid import id", "Expected the policy name.")
		return
	}
	got, err := r.readTop(req.ID, types.MapNull(placementType))
	if err != nil {
		resp.Diagnostics.AddError("Reading policy", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &got)...)
}
