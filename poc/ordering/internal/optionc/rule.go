// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package optionc is option C: every rule and every section is its own
// resource and carries its own sparse position. A rule names its section in
// section_id (none means the top level). There is no ordering resource. It
// needs the mock API's positions extension, which stores the position and
// keeps each container sorted by it.
package optionc

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/writeretry"
)

var (
	_ resource.ResourceWithConfigure   = &ruleResource{}
	_ resource.ResourceWithModifyPlan  = &ruleResource{}
	_ resource.ResourceWithImportState = &ruleResource{}
)

type ruleResource struct{ client *mockapi.Client }

func NewRuleResource() resource.Resource { return &ruleResource{} }

type ruleModel struct {
	ID          types.String `tfsdk:"id"`
	Policy      types.String `tfsdk:"policy"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	Action      types.String `tfsdk:"action"`
	SectionID   types.String `tfsdk:"section_id"`
	Position    types.Int64  `tfsdk:"position"`
}

func (r *ruleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_rule_c"
}

func positionAttr(scope string) schema.Int64Attribute {
	return schema.Int64Attribute{
		MarkdownDescription: "Where the item sits " + scope + ", lowest first. Unique within that container. " +
			"Leave gaps (10, 20, 30) so an insert never renumbers anything.",
		Required:   true,
		Validators: []validator.Int64{int64validator.AtLeast(1)},
	}
}

func (r *ruleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option C: one rule, and where it sits: `section_id` (none for the top level) and `position`.",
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
			"enabled": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			"action": schema.StringAttribute{
				MarkdownDescription: "`allow` or `block`.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.OneOf("allow", "block")},
			},
			"section_id": schema.StringAttribute{
				MarkdownDescription: "The `orderpoc_section_c` holding this rule. Unset means the top level of the policy.",
				Optional:            true,
			},
			"position": positionAttr("in its section, or at the top level"),
		},
	}
}

func (r *ruleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configure(req.ProviderData, &resp.Diagnostics)
}

func (m ruleModel) input() mockapi.RuleInput {
	return mockapi.RuleInput{Name: m.Name.ValueString(), Description: m.Description.ValueString(), Enabled: m.Enabled.ValueBool(), Action: m.Action.ValueString()}
}

func (r *ruleResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	requirePositions(r.client, &resp.Diagnostics)
	var plan ruleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Position.IsUnknown() || plan.SectionID.IsUnknown() || plan.Name.IsUnknown() {
		// A section created in this apply has no id yet, so the container is
		// unknown and the tie check waits for the server.
		return
	}
	key := "new-rule:" + plan.Name.ValueString()
	if !plan.ID.IsUnknown() && !plan.ID.IsNull() {
		key = "rule:" + plan.ID.ValueString()
	}
	display := fmt.Sprintf("rule %q", plan.Name.ValueString())
	container := plan.SectionID.ValueString()
	if other, tie := positionsFor(r.client).claim(plan.Policy.ValueString(), container, plan.Position.ValueInt64(), key, display); tie {
		resp.Diagnostics.AddAttributeError(path.Root("position"), "Position already planned", tieError(plan.Position.ValueInt64(), container, display, other))
	}
}

func (r *ruleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ruleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	policy, section, pos := plan.Policy.ValueString(), plan.SectionID.ValueString(), plan.Position.ValueInt64()
	// Created directly at its position: no window where it is live elsewhere.
	var created mockapi.Rule
	err := writeretry.Do(func() (err error) {
		created, err = r.client.CreateRuleAt(policy, plan.input(), section, &pos)
		return err
	})
	if errors.Is(err, mockapi.ErrPositionTaken) {
		// Someone holds the position, possibly an item moving away in this
		// same apply: create parked at the end, then wait for the spot.
		err = writeretry.Do(func() (err error) {
			created, err = r.client.CreateRuleAt(policy, plan.input(), section, nil)
			return err
		})
		if err == nil {
			plan.ID = types.StringValue(created.ID)
			resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
			err = placeRule(r.client, policy, created.ID, section, pos)
		}
	}
	if err != nil {
		resp.Diagnostics.AddError("Creating rule", err.Error())
		return
	}
	plan.ID = types.StringValue(created.ID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ruleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ruleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := r.client.GetRule(state.Policy.ValueString(), state.ID.ValueString())
	if errors.Is(err, mockapi.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading rule", err.Error())
		return
	}
	state.Name = types.StringValue(got.Name)
	state.Description = optionalString(got.Description)
	state.Enabled = types.BoolValue(got.Enabled)
	state.Action = types.StringValue(got.Action)
	state.SectionID = optionalString(got.SectionID)
	if got.Position != nil {
		state.Position = types.Int64Value(*got.Position)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ruleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state ruleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	policy, id := plan.Policy.ValueString(), plan.ID.ValueString()
	if !plan.Name.Equal(state.Name) || !plan.Description.Equal(state.Description) || !plan.Enabled.Equal(state.Enabled) || !plan.Action.Equal(state.Action) {
		err := writeretry.Do(func() error { _, err := r.client.UpdateRule(policy, id, plan.input()); return err })
		if err != nil {
			resp.Diagnostics.AddError("Updating rule", err.Error())
			return
		}
	}
	if !plan.SectionID.Equal(state.SectionID) || !plan.Position.Equal(state.Position) {
		if err := placeRule(r.client, policy, id, plan.SectionID.ValueString(), plan.Position.ValueInt64()); err != nil {
			resp.Diagnostics.AddError("Placing rule", err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ruleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ruleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	err := writeretry.Do(func() error { return r.client.DeleteRule(state.Policy.ValueString(), state.ID.ValueString()) })
	if err != nil && !errors.Is(err, mockapi.ErrNotFound) {
		resp.Diagnostics.AddError("Deleting rule", err.Error())
	}
}

// ImportState takes "<policy>/<rule id>".
func (r *ruleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	importPolicyID(ctx, req, resp, "rule")
}

func importPolicyID(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse, what string) {
	policy, id, ok := strings.Cut(req.ID, "/")
	if !ok || policy == "" || id == "" {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected <policy>/<%s id>, got %q.", what, req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("policy"), policy)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}

// requirePositions fails the plan when the provider is not configured with
// the positions extension: option C does not run on today's API.
func requirePositions(c *mockapi.Client, diags *diag.Diagnostics) {
	if c != nil && !c.Enabled(mockapi.ExtPositions) {
		diags.AddError("Option C needs the positions extension",
			"orderpoc_rule_c and orderpoc_section_c store their position on the server, which today's API cannot do. "+
				"Add \"positions\" to the provider's extensions.")
	}
}

func configure(data any, diags *diag.Diagnostics) *mockapi.Client {
	if data == nil {
		return nil
	}
	c, ok := data.(*mockapi.Client)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("got %T", data))
	}
	return c
}

// The API has no null, only "". An unset value stays null in state so a
// configuration that omits it shows no diff.
func optionalString(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}
