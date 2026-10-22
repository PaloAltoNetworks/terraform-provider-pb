// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionb

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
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
	Rules       types.Map    `tfsdk:"rules"`
	Order       types.List   `tfsdk:"order"`
	Unlisted    types.Map    `tfsdk:"unlisted"`
}

func (r *sectionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_section_b"
}

// Schema attributes shared with orderpoc_policy_order_b.
func membersAttr(what string) schema.MapAttribute {
	return schema.MapAttribute{
		MarkdownDescription: "Label to id of every " + what + ". Labels are yours to choose and only name entries in `order`.",
		ElementType:         types.StringType,
		Optional:            true,
		Computed:            true,
		Default:             mapdefault.StaticValue(types.MapValueMust(types.StringType, map[string]attr.Value{})),
	}
}

func orderAttr() schema.ListAttribute {
	return schema.ListAttribute{
		MarkdownDescription: "Every label of the map above, once each, in evaluation order.",
		ElementType:         types.StringType,
		Optional:            true,
		Computed:            true,
		Default:             listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
	}
}

func unlistedAttr() schema.MapAttribute {
	return schema.MapAttribute{
		MarkdownDescription: "Id to name of live items in this container that the configuration does not list " +
			"(made outside Terraform). A plan fails while any is unlisted.",
		ElementType: types.StringType,
		Computed:    true,
	}
}

func (r *sectionResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option B: a section, and the order of the rules in it. Its own place at the top level " +
			"is set by `orderpoc_policy_order_b`.",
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
			"rules":       membersAttr("rule in this section"),
			"order":       orderAttr(),
			"unlisted":    unlistedAttr(),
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
	resp.Diagnostics.Append(validate(cfg.Rules, cfg.Order, "rules", "order")...)
}

func (m sectionModel) display() string {
	if id := m.ID.ValueString(); id != "" && !m.ID.IsUnknown() {
		return fmt.Sprintf("section %q (%s)", m.Name.ValueString(), id)
	}
	return fmt.Sprintf("new section %q", m.Name.ValueString())
}

// owner is the claim key: the id once known, the name before create.
func (m sectionModel) owner() string {
	if id := m.ID.ValueString(); id != "" && !m.ID.IsUnknown() {
		return "section:" + id
	}
	return "new-section:" + m.Policy.ValueString() + "/" + m.Name.ValueString()
}

func (r *sectionResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan sectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Rules.IsUnknown() || plan.Order.IsUnknown() {
		return
	}
	ids, _ := wanted(plan.Rules, plan.Order)
	if !req.State.Raw.IsNull() {
		var state sectionModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		resp.Diagnostics.Append(checkUnlisted(state.Unlisted, ids, state.display())...)
	}
	resp.Diagnostics.Append(checkClaims(r.client, plan.owner(), plan.display(), ids)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// After this apply the section holds exactly what it lists.
	plan.Unlisted = types.MapValueMust(types.StringType, map[string]attr.Value{})
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func (r *sectionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan sectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Empty and at the bottom, where it affects nothing until it is placed.
	var created mockapi.Section
	err := retry(func() (err error) {
		created, err = r.client.CreateSection(plan.Policy.ValueString(), r.input(plan), &mockapi.Placement{Where: mockapi.Bottom})
		return err
	})
	if err != nil {
		resp.Diagnostics.AddError("Creating section", err.Error())
		return
	}
	plan.ID = types.StringValue(created.ID)
	// Saved before placing rules, so a failure below leaves a section that the
	// next plan knows about rather than an orphan.
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	if err := r.place(ctx, plan); err != nil {
		resp.Diagnostics.AddError("Placing the section's rules", err.Error())
	}
}

func (r *sectionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state sectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !plan.Name.Equal(state.Name) || !plan.Description.Equal(state.Description) {
		err := retry(func() error {
			_, err := r.client.UpdateSection(plan.Policy.ValueString(), plan.ID.ValueString(), r.input(plan))
			return err
		})
		if err != nil {
			resp.Diagnostics.AddError("Updating section", err.Error())
			return
		}
	}
	if err := r.place(ctx, plan); err != nil {
		resp.Diagnostics.AddError("Placing the section's rules", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *sectionResource) input(m sectionModel) mockapi.SectionInput {
	return mockapi.SectionInput{Name: m.Name.ValueString(), Description: m.Description.ValueString()}
}

// place pulls the listed rules into the section, in order, then checks they
// stayed there.
func (r *sectionResource) place(ctx context.Context, plan sectionModel) error {
	policy, id := plan.Policy.ValueString(), plan.ID.ValueString()
	want, _ := wanted(plan.Rules, plan.Order)
	layout, err := policytree.ReadLayout(r.client, policy)
	if err != nil {
		return err
	}
	if err := moveAll(r.client, policy, pullMoves(layout, id, want)); err != nil {
		return err
	}
	if layout, err = policytree.ReadLayout(r.client, policy); err != nil {
		return err
	}
	return verifyPlaced(layout, id, want, plan.display())
}

func (r *sectionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state sectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, found, err := r.readSection(state.Policy.ValueString(), state.ID.ValueString(), labelsByID(state.Rules))
	if err != nil {
		resp.Diagnostics.AddError("Reading section", err.Error())
		return
	}
	if !found {
		resp.State.RemoveResource(ctx)
		return
	}
	got.Policy = state.Policy
	resp.Diagnostics.Append(resp.State.Set(ctx, &got)...)
}

// readSection rebuilds the section from the listing alone: content from its
// row, members from the rows that follow it. labels nil means import.
func (r *sectionResource) readSection(policy, id string, labels map[string]string) (sectionModel, bool, error) {
	layout, err := policytree.ReadLayout(r.client, policy)
	if err != nil {
		return sectionModel{}, false, err
	}
	for _, it := range layout.Items {
		if it.Section == nil || it.Section.ID != id {
			continue
		}
		live := containerOf(layout, id)
		if labels == nil {
			labels = importLabels(live)
		}
		m := sectionModel{
			ID:          types.StringValue(id),
			Policy:      types.StringValue(policy),
			Name:        types.StringValue(it.Section.Name),
			Description: optionalString(it.Section.Description),
		}
		m.Rules, m.Order, m.Unlisted = fromLive(live, labels)
		return m, true, nil
	}
	return sectionModel{}, false, nil
}

// Delete empties the section first, the same way option A does in one
// resource: its remaining rules move to the bottom of the top level, then the
// section, now empty, is deleted. Only today's API is used. Rules being
// deleted in the same apply are destroyed after this (the section depends on
// them); rules being kept are then placed by orderpoc_policy_order_b.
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
	var release []mockapi.Move
	for _, x := range containerOf(layout, id) {
		release = append(release, mockapi.Move{Subject: x.id, Target: mockapi.Placement{Where: mockapi.Bottom}})
	}
	if err := moveAll(r.client, policy, release); err != nil {
		resp.Diagnostics.AddError("Moving the section's rules out", err.Error())
		return
	}
	err = retry(func() error { return r.client.DeleteSection(policy, id) })
	if err != nil && !errors.Is(err, mockapi.ErrNotFound) {
		resp.Diagnostics.AddError("Deleting section", err.Error())
	}
}

// ImportState takes "<policy>/<section id>". Labels come from rule names.
func (r *sectionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	policy, id, ok := strings.Cut(req.ID, "/")
	if !ok || policy == "" || id == "" {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected <policy>/<section id>, got %q.", req.ID))
		return
	}
	got, found, err := r.readSection(policy, id, nil)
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
