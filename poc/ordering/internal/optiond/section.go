// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"context"
	"errors"
	"fmt"
	"strings"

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
	Type        types.String `tfsdk:"type"`
	Items       types.List   `tfsdk:"items"`
	Placements  types.Map    `tfsdk:"placements"`
	Unlisted    types.Map    `tfsdk:"unlisted"`
}

func (r *sectionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_section_d"
}

func (r *sectionResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option D: a section, and its rules with their positions. It owns everything in it: a rule " +
			"in it that it does not list is deleted. Its own place at the top level is set by `orderpoc_policy_d`, when " +
			"the whole policy is managed.",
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
			"type":        typeAttr(kindSection),
			"items": func() schema.ListAttribute {
				a := itemsAttr("The section's rules, each `{ id = orderpoc_rule_d.x, position = 10 }`. The positions set " +
					"the order, whatever order they are written in. Write-only: the plan shows `placements`.")
				a.Optional = true
				return a
			}(),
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
	resp.Diagnostics.Append(validate(cfg.Items, cfg.Policy, kindRule)...)
}

func (m sectionModel) display() string {
	if id := m.ID.ValueString(); id != "" && !m.ID.IsUnknown() {
		return fmt.Sprintf("orderpoc_section_d %q (%s)", m.Name.ValueString(), id)
	}
	return fmt.Sprintf("new orderpoc_section_d %q", m.Name.ValueString())
}

// owner is the claim key: the id once known, the name before create.
func (m sectionModel) owner() claimant {
	if id := m.ID.ValueString(); id != "" && !m.ID.IsUnknown() {
		return claimant{key: "section:" + id, display: m.display()}
	}
	return claimant{key: "new-section:" + m.Policy.ValueString() + "/" + m.Name.ValueString(), display: m.display()}
}

func (r *sectionResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	requirePositions(r.client, &resp.Diagnostics)
	var plan sectionModel
	var items types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("items"), &items)...)
	if resp.Diagnostics.HasError() || items.IsUnknown() || r.client == nil {
		return
	}
	reg := regFor(r.client)

	if !plan.ID.IsUnknown() && !plan.ID.IsNull() {
		if by := reg.markManaged(plan.ID.ValueString(), plan.display()); by != "" {
			resp.Diagnostics.AddError("Item defined but not listed",
				fmt.Sprintf("%s is in %s, which does not list it. It is not deleted because it is defined in this configuration. "+
					"List it in %s, or remove the resource.", plan.display(), by, by))
		}
	}
	if by := reg.registerSection(plan.Policy.ValueString(), plan.Name.ValueString(), plan.display()); by != "" {
		resp.Diagnostics.AddError("Section not listed by the policy",
			fmt.Sprintf("%s is not in the items of %s. When the whole policy is managed, every section belongs in the "+
				"policy's items.", plan.display(), by))
	}
	planned := knownIDs(items)
	resp.Diagnostics.Append(checkClaims(r.client, plan.owner(), planned)...)

	if !req.State.Raw.IsNull() {
		var state sectionModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		resp.Diagnostics.Append(planStrays(r.client, strays(state.Unlisted, planned, nil), state.display())...)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	// After this apply the section holds exactly what it lists.
	plan.Placements = placementsFromItems(items)
	plan.Unlisted = emptyMap()
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func (m sectionModel) input() mockapi.SectionInput {
	return mockapi.SectionInput{Name: m.Name.ValueString(), Description: m.Description.ValueString()}
}

// Create makes the section empty, at the end of the top level after a gap,
// like a new rule, then moves its rules in.
func (r *sectionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan sectionModel
	var items types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("items"), &items)...)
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
	// Saved before placing rules, so a failure below leaves a section that the
	// next plan knows about rather than an orphan. Nothing is placed yet, so
	// placements is empty until the rules are in.
	saved := plan
	saved.Placements = emptyPlacements()
	resp.Diagnostics.Append(resp.State.Set(ctx, &saved)...)
	if err := r.apply(plan, items, nil); err != nil {
		resp.Diagnostics.AddError("Placing the section's rules", err.Error())
		return
	}
	// Every id is known now, including those unknown in the plan.
	plan.Placements = placementsFromItems(items)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *sectionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state sectionModel
	var items types.List
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("items"), &items)...)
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
	if err := r.apply(plan, items, &state); err != nil {
		resp.Diagnostics.AddError("Placing the section's rules", err.Error())
		return
	}
	plan.Placements = placementsFromItems(items)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// apply deletes the strays the plan listed, then puts every listed rule at its
// position in the section, pulling it from wherever it is.
func (r *sectionResource) apply(plan sectionModel, items types.List, prior *sectionModel) error {
	policy, id := plan.Policy.ValueString(), plan.ID.ValueString()
	planned := knownIDs(items)
	dropped := map[string]bool{}
	if prior != nil {
		if err := deleteStrays(r.client, policy, id, strays(prior.Unlisted, planned, nil), kindRule); err != nil {
			return err
		}
		for prev := range placedIDs(prior.Placements) {
			if !planned[prev] {
				dropped[prev] = true
			}
		}
	}
	wants := wantsOf(elements(items))
	if err := placeAll(r.client, policy, id, wants, dropped); err != nil {
		return err
	}
	return verifyPlaced(r.client, policy, id, wants, plan.display())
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

// readSection rebuilds the section from the listing alone: content from its
// row, members from the rows that follow it. A null prior means import.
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
			Type:        types.StringValue(kindSection),
			Items:       types.ListNull(entryType),
		}
		m.Placements, m.Unlisted = fromLive(layout, id, policy, prior)
		return m, true, nil
	}
	return sectionModel{}, false, nil
}

// Delete empties the section first: its remaining rules move to the end of the
// top level, then the section, now empty, is deleted. A section lists its
// rules, so Terraform destroys it before them: rules being deleted in the same
// apply are deleted after this, and rules being kept are then placed by
// whichever container now lists them.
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
		w := want{id: rule.ID, name: rule.Name, kind: kindRule}
		if err := park(r.client, policy, "", func(temp int64) error { return place(r.client, policy, "", w, temp) }); err != nil {
			resp.Diagnostics.AddError("Moving the section's rules out", err.Error())
			return
		}
	}
	err = writeretry.Do(func() error { return r.client.DeleteSection(policy, id) })
	if err != nil && !errors.Is(err, mockapi.ErrNotFound) {
		resp.Diagnostics.AddError("Deleting section", err.Error())
	}
}

// ImportState takes "<policy>/<section id>"; every rule in it is listed.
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
