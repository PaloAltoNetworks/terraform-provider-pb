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
		MarkdownDescription: "Option D: the top level of a policy, its rules and sections with their positions. One per " +
			"policy, and only with the provider's `management = \"policy\"`. It owns the whole top level: an item there " +
			"that it does not list is deleted.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"policy": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"items": func() schema.ListAttribute {
				a := itemsAttr("Top-level rules and sections, each `{ id = orderpoc_rule_d.x, position = 10 }` or " +
					"`{ id = orderpoc_section_d.y, position = 30 }`. The positions set the order, whatever order they are " +
					"written in. Write-only: the plan shows `placements`.")
				a.Required = true
				return a
			}(),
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
	resp.Diagnostics.Append(validate(cfg.Items, cfg.Policy, kindRule, kindSection)...)
}

func (m policyModel) display() string {
	return fmt.Sprintf("orderpoc_policy_d %q", m.Policy.ValueString())
}

// owner tells two policy resources of one policy apart by what they list; a
// re-plan of the same resource lists the same.
func (m policyModel) owner(items types.List) claimant {
	var names []string
	for _, e := range elements(items) {
		names = append(names, e.kind+":"+e.name)
	}
	sort.Strings(names)
	return claimant{key: "policy:" + m.Policy.ValueString() + ":" + strings.Join(names, ","), display: m.display()}
}

func (r *policyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	requirePositions(r.client, &resp.Diagnostics)
	var plan policyModel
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
	owner := plan.owner(items)
	policy := plan.Policy.ValueString()

	if other := reg.registerPolicy(policy, owner); other != "" {
		resp.Diagnostics.AddError("Two policy resources for one policy",
			fmt.Sprintf("Policy %q has more than one orderpoc_policy_d. A policy has exactly one: merge their items.", policy))
	} else {
		// Only the first policy resource's sections count, so a second one
		// cannot make sections look unlisted.
		sections := map[string]bool{}
		for _, e := range elements(items) {
			if e.kind == kindSection && e.nameOK {
				sections[e.name] = true
			}
		}
		for _, missing := range reg.listSections(policy, sections) {
			resp.Diagnostics.AddError("Section not listed by the policy",
				fmt.Sprintf("%s is not in the items of %s. When the whole policy is managed, every section belongs in the "+
					"policy's items.", missing, plan.display()))
		}
	}
	planned := knownIDs(items)
	resp.Diagnostics.Append(checkClaims(r.client, owner, planned)...)

	if !req.State.Raw.IsNull() {
		var state policyModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		resp.Diagnostics.Append(planStrays(r.client, r.strays(state, planned, owner.key), state.display())...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.ID.IsUnknown() {
		plan.ID = plan.Policy
	}
	// After this apply the top level holds exactly what it lists: strays are
	// deleted, and items a section lists have moved into it.
	plan.Placements = placementsFromItems(items)
	plan.Unlisted = emptyMap()
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// strays is what this apply deletes from the top level. A top-level item a
// section lists is not one: that section is taking it. Sections are planned
// and applied before the policy, which lists them, so their claims are
// always recorded by the time the policy looks.
func (r *policyResource) strays(state policyModel, planned map[string]bool, ownerKey string) map[string]string {
	reg := regFor(r.client)
	return strays(state.Unlisted, planned, func(id string) bool { return reg.claimedByOther(id, ownerKey) != "" })
}

func (r *policyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan policyModel
	var items types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("items"), &items)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.apply(plan, items, nil); err != nil {
		resp.Diagnostics.AddError("Placing the top level", err.Error())
		return
	}
	// Every id is known now, including those unknown in the plan.
	plan.Placements = placementsFromItems(items)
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
	if err := r.apply(plan, items, &state); err != nil {
		resp.Diagnostics.AddError("Placing the top level", err.Error())
		return
	}
	plan.Placements = placementsFromItems(items)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// apply deletes stray rules, places every listed item, then deletes stray
// sections, which placing has emptied of any rule this policy lists.
func (r *policyResource) apply(plan policyModel, items types.List, prior *policyModel) error {
	policy := plan.Policy.ValueString()
	planned := knownIDs(items)
	gone := map[string]string{}
	dropped := map[string]bool{}
	if prior != nil {
		gone = r.strays(*prior, planned, plan.owner(items).key)
		for prev := range placedIDs(prior.Placements) {
			if !planned[prev] {
				dropped[prev] = true
			}
		}
	}
	if err := deleteStrays(r.client, policy, "", gone, kindRule); err != nil {
		return err
	}
	wants := wantsOf(elements(items))
	if err := placeAll(r.client, policy, "", wants, dropped); err != nil {
		return err
	}
	if err := deleteStrays(r.client, policy, "", gone, kindSection); err != nil {
		return err
	}
	return verifyPlaced(r.client, policy, "", wants, plan.display())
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
	m := policyModel{ID: types.StringValue(policy), Policy: types.StringValue(policy), Items: types.ListNull(entryType)}
	m.Placements, m.Unlisted = fromLive(layout, "", policy, prior)
	return m, nil
}

// Delete stops Terraform managing the top level. Nothing moves or is deleted:
// the rules and sections belong to their own resources.
func (r *policyResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {}

// ImportState takes the policy name; every top-level item is listed.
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
