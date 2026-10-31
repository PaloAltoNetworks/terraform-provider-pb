// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package optiond is option D: every rule is its own orderpoc_rule_d with no
// position, each section is an orderpoc_section_d listing its rules with
// sparse positions, and an optional orderpoc_policy_d lists the top level the
// same way. A configuration manages either the whole policy (with the policy
// resource) or only some sections (without it), as the provider's
// `management` setting says. A container owns everything in it: an item it
// does not list is deleted. It needs the mock API's positions extension.
package optiond

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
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
	Type        types.String `tfsdk:"type"`
}

func (r *ruleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_rule_d"
}

// typeAttr is a constant, known at plan time, so a container can check what it
// is given before anything is created.
func typeAttr(kind string) schema.StringAttribute {
	return schema.StringAttribute{
		MarkdownDescription: "Always `" + kind + "`. Lets a container check what it lists.",
		Computed:            true,
		Default:             stringdefault.StaticString(kind),
	}
}

func (r *ruleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option D: one rule's content. Where it sits is set by the `orderpoc_section_d` or " +
			"`orderpoc_policy_d` that lists it. A new rule is created at the bottom of the policy, outside any section, " +
			"and stays there until a container places it.",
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
			"type": typeAttr(kindRule),
		},
	}
}

func (r *ruleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configure(req.ProviderData, &resp.Diagnostics)
}

func (m ruleModel) input() mockapi.RuleInput {
	return mockapi.RuleInput{Name: m.Name.ValueString(), Description: m.Description.ValueString(), Enabled: m.Enabled.ValueBool(), Action: m.Action.ValueString()}
}

func (m *ruleModel) fill(r mockapi.Rule) {
	m.ID = types.StringValue(r.ID)
	m.Name = types.StringValue(r.Name)
	m.Description = optionalString(r.Description)
	m.Enabled = types.BoolValue(r.Enabled)
	m.Action = types.StringValue(r.Action)
	m.Type = types.StringValue(kindRule)
}

func (m ruleModel) display() string {
	return fmt.Sprintf("orderpoc_rule_d %q (%s)", m.Name.ValueString(), m.ID.ValueString())
}

// ModifyPlan records that this rule is managed here, and fails if a container
// already planned to delete it as unlisted.
func (r *ruleResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	requirePositions(r.client, &resp.Diagnostics)
	var plan ruleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.ID.IsUnknown() || plan.ID.IsNull() || r.client == nil {
		return
	}
	if by := regFor(r.client).markManaged(plan.ID.ValueString(), plan.display()); by != "" {
		resp.Diagnostics.AddError("Item defined but not listed",
			fmt.Sprintf("%s is in %s, which does not list it. It is not deleted because it is defined in this configuration. "+
				"List it in a container (%s or another one), or remove the resource.", plan.display(), by, by))
	}
}

// Create puts the rule at the bottom of the top level: under a final deny it
// is never evaluated, until its container moves it into place. It goes after
// a gap, not at the next free ten, so it never takes a position the
// configuration gives another item.
func (r *ruleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ruleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var created mockapi.Rule
	err := park(r.client, plan.Policy.ValueString(), "", func(pos int64) (err error) {
		created, err = r.client.CreateRuleAt(plan.Policy.ValueString(), plan.input(), "", &pos)
		return err
	})
	if err != nil {
		resp.Diagnostics.AddError("Creating rule", err.Error())
		return
	}
	plan.fill(created)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read also warns, when only sections are managed, about a rule left at the
// top level: no section lists it, and nothing will.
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
	state.fill(got.Rule)
	if got.SectionID == "" && regFor(r.client).management() == ManageSections {
		resp.Diagnostics.AddAttributeWarning(path.Root("id"), "Rule is in no section",
			fmt.Sprintf("%s is at the bottom of policy %q, outside any section. With management = %q every orderpoc_rule_d "+
				"belongs in an orderpoc_section_d: list it in one (it moves there on apply), or remove the resource.",
				state.display(), state.Policy.ValueString(), ManageSections))
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ruleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ruleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var updated mockapi.Rule
	err := writeretry.Do(func() (err error) {
		updated, err = r.client.UpdateRule(plan.Policy.ValueString(), plan.ID.ValueString(), plan.input())
		return err
	})
	if err != nil {
		resp.Diagnostics.AddError("Updating rule", err.Error())
		return
	}
	plan.fill(updated)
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
	policy, id, ok := strings.Cut(req.ID, "/")
	if !ok || policy == "" || id == "" {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected <policy>/<rule id>, got %q.", req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("policy"), policy)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}

// requirePositions fails the plan when the provider is not configured with
// the positions extension: option D does not run on today's API.
func requirePositions(c *mockapi.Client, diags *diag.Diagnostics) {
	if c != nil && !c.Enabled(mockapi.ExtPositions) {
		diags.AddError("Option D needs the positions extension",
			"Option D's containers store each item's position on the server, which today's API cannot do. "+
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

// The API has no null, only "". An unset description stays null in state so a
// configuration that omits it shows no diff.
func optionalString(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}
