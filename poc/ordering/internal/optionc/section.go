// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionc

import (
	"context"
	"errors"
	"fmt"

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
	_ resource.ResourceWithConfigure   = &sectionResource{}
	_ resource.ResourceWithModifyPlan  = &sectionResource{}
	_ resource.ResourceWithImportState = &sectionResource{}
)

type sectionResource struct{ client *mockapi.Client }

func NewSectionResource() resource.Resource { return &sectionResource{} }

type sectionModel struct {
	ID          types.String `tfsdk:"id"`
	Policy      types.String `tfsdk:"policy"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Position    types.Int64  `tfsdk:"position"`
}

func (r *sectionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_section_c"
}

func (r *sectionResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option C: one section, and its position at the top level. Its rules point at it with `section_id`.",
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
			"position":    positionAttr("at the top level, sharing one scale with top-level rules"),
		},
	}
}

func (r *sectionResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configure(req.ProviderData, &resp.Diagnostics)
}

func (r *sectionResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	requirePositions(r.client, &resp.Diagnostics)
	var plan sectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Position.IsUnknown() || plan.Name.IsUnknown() {
		return
	}
	key := "new-section:" + plan.Name.ValueString()
	if !plan.ID.IsUnknown() && !plan.ID.IsNull() {
		key = "section:" + plan.ID.ValueString()
	}
	display := fmt.Sprintf("section %q", plan.Name.ValueString())
	if other, tie := positionsFor(r.client).claim(plan.Policy.ValueString(), "", plan.Position.ValueInt64(), key, display); tie {
		resp.Diagnostics.AddAttributeError(path.Root("position"), "Position already planned", tieError(plan.Position.ValueInt64(), "", display, other))
	}
}

func (m sectionModel) input() mockapi.SectionInput {
	return mockapi.SectionInput{Name: m.Name.ValueString(), Description: m.Description.ValueString()}
}

func (r *sectionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan sectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	policy, pos := plan.Policy.ValueString(), plan.Position.ValueInt64()
	var created mockapi.Section
	err := writeretry.Do(func() (err error) {
		created, err = r.client.CreateSectionAt(policy, plan.input(), &pos)
		return err
	})
	if errors.Is(err, mockapi.ErrPositionTaken) {
		err = writeretry.Do(func() (err error) {
			created, err = r.client.CreateSectionAt(policy, plan.input(), nil)
			return err
		})
		if err == nil {
			plan.ID = types.StringValue(created.ID)
			resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
			err = placeSection(r.client, policy, created.ID, pos)
		}
	}
	if err != nil {
		resp.Diagnostics.AddError("Creating section", err.Error())
		return
	}
	plan.ID = types.StringValue(created.ID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read uses the listing: a section's row carries its name, description and
// position, so no per-section call exists or is needed.
func (r *sectionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state sectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	layout, err := policytree.ReadLayout(r.client, state.Policy.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Reading section", err.Error())
		return
	}
	for _, it := range layout.Items {
		if it.Section == nil || it.Section.ID != state.ID.ValueString() {
			continue
		}
		state.Name = types.StringValue(it.Section.Name)
		state.Description = optionalString(it.Section.Description)
		if it.Section.Position != nil {
			state.Position = types.Int64Value(*it.Section.Position)
		}
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
		return
	}
	resp.State.RemoveResource(ctx)
}

func (r *sectionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state sectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	policy, id := plan.Policy.ValueString(), plan.ID.ValueString()
	if !plan.Name.Equal(state.Name) || !plan.Description.Equal(state.Description) {
		err := writeretry.Do(func() error { _, err := r.client.UpdateSection(policy, id, plan.input()); return err })
		if err != nil {
			resp.Diagnostics.AddError("Updating section", err.Error())
			return
		}
	}
	if !plan.Position.Equal(state.Position) {
		if err := placeSection(r.client, policy, id, plan.Position.ValueInt64()); err != nil {
			resp.Diagnostics.AddError("Placing section", err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete deletes the section. Its rules point at it (section_id), so when they
// are deleted too, Terraform deletes them first and the section is empty here.
// When they are kept, Terraform deletes the section before it updates them, so
// it still holds them: the API refuses, unless it releases the rules itself
// (the release-section-rules extension). This resource cannot empty itself,
// because where a rule goes belongs to that rule.
func (r *sectionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state sectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	err := writeretry.Do(func() error { return r.client.DeleteSection(state.Policy.ValueString(), state.ID.ValueString()) })
	switch {
	case errors.Is(err, mockapi.ErrSectionNotEmpty):
		resp.Diagnostics.AddError("Section still holds rules",
			err.Error()+"\n\nThe rules being kept still point at this section when it is deleted. Apply in two steps: first point "+
				"the rules elsewhere (change their section_id) and apply, then remove the section. Or enable the API's "+
				"release-section-rules extension, which moves the rules out when a section is deleted.")
	case err != nil && !errors.Is(err, mockapi.ErrNotFound):
		resp.Diagnostics.AddError("Deleting section", err.Error())
	}
}

// ImportState takes "<policy>/<section id>".
func (r *sectionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPolicyID(ctx, req, resp, "section")
}
