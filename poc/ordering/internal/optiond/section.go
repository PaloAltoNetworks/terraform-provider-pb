// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
	"example.com/terraform-provider-orderpoc/internal/writeretry"
)

var (
	_ resource.ResourceWithConfigure      = &sectionResource{}
	_ resource.ResourceWithModifyPlan     = &sectionResource{}
	_ resource.ResourceWithValidateConfig = &sectionResource{}
	_ resource.ResourceWithImportState    = &sectionResource{}
)

type sectionResource struct{ client *mockapi.Client }

func NewSectionResource() resource.Resource { return &sectionResource{} }

type sectionModel struct {
	ID          types.String `tfsdk:"id"`
	Policy      types.String `tfsdk:"policy"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Rules       types.List   `tfsdk:"rules"`
	Placements  types.Map    `tfsdk:"placements"`
	Unlisted    types.Map    `tfsdk:"unlisted"`
}

func (r *sectionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_section_d"
}

func (r *sectionResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option D: one section of a policy, and its rules with their positions, written inline. Only with " +
			"the provider's `management = \"sections\"`: the whole policy is managed by `orderpoc_policy_d` otherwise. It owns " +
			"everything in the section: a rule in it that it does not list is deleted. Where the section sits at the top level " +
			"is not managed.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"policy": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"name":        schema.StringAttribute{Required: true},
			"description": schema.StringAttribute{Optional: true},
			"rules": rulesAttribute("The section's rules, in position order. The positions set the order, and the plan fails if " +
				"the rules are not written in position order. Write-only: the plan shows `placements`."),
			"placements": placementsAttr(),
			"unlisted":   unlistedAttr(),
		},
	}
}

func (r *sectionResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configure(req.ProviderData, &resp.Diagnostics)
}

func (r *sectionResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg sectionModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(validateRules(cfg.Rules)...)
}

func (m sectionModel) display() string {
	if id := m.ID.ValueString(); id != "" && !m.ID.IsUnknown() {
		return fmt.Sprintf("orderpoc_section_d %q (%s)", m.Name.ValueString(), id)
	}
	return fmt.Sprintf("new orderpoc_section_d %q", m.Name.ValueString())
}

func (r *sectionResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	requirePositions(r.client, &resp.Diagnostics)
	var plan, state sectionModel
	var rules types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("rules"), &rules)...)
	if resp.Diagnostics.HasError() || rules.IsUnknown() || r.client == nil {
		return
	}
	if regFor(r.client).management() == ManagePolicy {
		resp.Diagnostics.AddError("Section resource not allowed",
			fmt.Sprintf("The provider is set to management = %q, which manages the whole policy: its sections are written "+
				"inside orderpoc_policy_d, and a policy deletes any section it does not list. Remove %s, or set management = %q "+
				"to manage sections only.", ManagePolicy, plan.display(), ManageSections))
		return
	}
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	nodes, complete := buildNodes(rulesOf(rules), "", indexPlacements(state.Placements).carry)
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(warnStrays(strays(state.Unlisted, idsOf(nodes)), state.display())...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	// After this apply the section holds exactly what it lists.
	plan.Placements = placementsOf(nodes, complete)
	plan.Unlisted = emptyMap()
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func (m sectionModel) input() mockapi.SectionInput {
	return mockapi.SectionInput{Name: m.Name.ValueString(), Description: m.Description.ValueString()}
}

func emptyPlacements() types.Map { return types.MapValueMust(placementType, map[string]attr.Value{}) }

// Create makes the section empty, at the end of the top level after a gap,
// then creates its rules.
func (r *sectionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan sectionModel
	var rules types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("rules"), &rules)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var created mockapi.Section
	err := park(r.client, plan.Policy.ValueString(), "", func(pos int64) (err error) {
		created, err = r.client.CreateSectionAt(plan.Policy.ValueString(), plan.input(), &pos)
		return err
	})
	if err != nil {
		resp.Diagnostics.AddError("Creating section", err.Error())
		return
	}
	plan.ID = types.StringValue(created.ID)
	// Saved before the rules are created, so a failure below leaves a section
	// that the next plan knows about rather than an orphan. Nothing is placed
	// yet, so placements is empty until the rules are in.
	saved := plan
	saved.Placements = emptyPlacements()
	resp.Diagnostics.Append(resp.State.Set(ctx, &saved)...)
	nodes, err := r.apply(plan, rules, sectionModel{})
	if err != nil {
		// What this apply created is not in the state: remove it now.
		_ = deleteContents(r.client, plan.Policy.ValueString(), plan.ID.ValueString(), ownedBy(nodes).placed)
		resp.Diagnostics.AddError("Placing the section's rules", err.Error())
		return
	}
	// Every id is known now, including those unknown in the plan.
	plan.Placements = placementsOf(nodes, true)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *sectionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state sectionModel
	var rules types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("rules"), &rules)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !plan.Name.Equal(state.Name) || !plan.Description.Equal(state.Description) {
		err := writeretry.Do(func() error {
			_, err := r.client.UpdateSection(plan.Policy.ValueString(), plan.ID.ValueString(), plan.input())
			return err
		})
		if err != nil {
			resp.Diagnostics.AddError("Updating section", err.Error())
			return
		}
	}
	nodes, err := r.apply(plan, rules, state)
	if err != nil {
		resp.Diagnostics.AddError("Placing the section's rules", err.Error())
		return
	}
	plan.Placements = placementsOf(nodes, true)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// apply deletes what the section no longer lists, creates and updates its
// rules, and puts every rule at its position. prior is the state before this
// apply.
func (r *sectionResource) apply(plan sectionModel, rules types.List, prior sectionModel) ([]node, error) {
	// The plan already carried the ids of existing rules; new ones are unknown.
	nodes, _ := buildNodes(rulesOf(rules), "", indexPlacements(plan.Placements).carry)
	var gone map[string]string
	if !prior.Unlisted.IsNull() {
		gone = strays(prior.Unlisted, idsOf(nodes))
	}
	return applyTree(r.client, plan.Policy.ValueString(), plan.ID.ValueString(), plan.display(), nodes,
		indexPlacements(prior.Placements), gone)
}

func (r *sectionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state sectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, found, err := r.readSection(state.Policy.ValueString(), state.ID.ValueString(), state.Placements)
	if err != nil {
		resp.Diagnostics.AddError("Reading section", err.Error())
		return
	}
	if !found {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &got)...)
}

// readSection rebuilds the section from the listing and, for its rules, from
// the server. A null prior means import.
func (r *sectionResource) readSection(policy, id string, prior types.Map) (sectionModel, bool, error) {
	layout, err := policytree.ReadLayout(r.client, policy)
	if err != nil {
		return sectionModel{}, false, err
	}
	for _, it := range layout.Items {
		if it.Section == nil || it.Section.ID != id {
			continue
		}
		m := sectionModel{
			ID:          types.StringValue(id),
			Policy:      types.StringValue(policy),
			Name:        types.StringValue(it.Section.Name),
			Description: optionalString(it.Section.Description),
			Rules:       types.ListNull(ruleConfigType),
		}
		m.Placements, m.Unlisted, err = fromLive(r.client, layout, id, policy, prior)
		return m, true, err
	}
	return sectionModel{}, false, nil
}

// Delete deletes every rule in the section, then the section: it owns what is
// in it, including a rule it found that it does not list.
func (r *sectionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state sectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	policy, id := state.Policy.ValueString(), state.ID.ValueString()
	layout, err := policytree.ReadLayout(r.client, policy)
	if err != nil {
		resp.Diagnostics.AddError("Reading policy", err.Error())
		return
	}
	for _, rule := range sectionRules(layout, id) {
		if err := deleteItem(r.client, policy, rule.ID, kindRule); err != nil {
			resp.Diagnostics.AddError("Deleting the section's rules", err.Error())
			return
		}
	}
	err = writeretry.Do(func() error { return r.client.DeleteSection(policy, id) })
	if err != nil && !errors.Is(err, mockapi.ErrNotFound) {
		resp.Diagnostics.AddError("Deleting section", err.Error())
	}
}

// ImportState takes "<policy>/<section id>"; every rule in it is placed, with
// its content, so the configuration that writes them takes them over by name.
func (r *sectionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	policy, id, ok := strings.Cut(req.ID, "/")
	if !ok || policy == "" || id == "" {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected <policy>/<section id>, got %q.", req.ID))
		return
	}
	got, found, err := r.readSection(policy, id, types.MapNull(placementType))
	if err != nil {
		resp.Diagnostics.AddError("Reading section", err.Error())
		return
	}
	if !found {
		resp.Diagnostics.AddAttributeError(path.Root("id"), "Section not found", fmt.Sprintf("No section %s in policy %q.", id, policy))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &got)...)
}
