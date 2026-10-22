// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package optionb is option B: every rule is its own orderpoc_rule_b, each
// section is an orderpoc_section_b that orders its own rules, and one
// orderpoc_policy_order_b orders the top level. Order is lists of labels; no
// resource carries a number.
package optionb

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

var (
	_ resource.ResourceWithConfigure   = &ruleResource{}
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
}

func (r *ruleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_rule_b"
}

func (r *ruleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option B: one rule's content. Where it sits is not set here: an " +
			"`orderpoc_section_b` or the `orderpoc_policy_order_b` lists it. A new rule is created at the top " +
			"of the policy, as the API does, and stays there until its container places it.",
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
}

func (r *ruleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ruleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var created mockapi.Rule
	err := retry(func() (err error) {
		created, err = r.client.CreateRule(plan.Policy.ValueString(), plan.input(), nil)
		return err
	})
	if err != nil {
		resp.Diagnostics.AddError("Creating rule", err.Error())
		return
	}
	plan.fill(created)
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
	state.fill(got.Rule)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ruleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ruleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var updated mockapi.Rule
	err := retry(func() (err error) {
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
	err := retry(func() error { return r.client.DeleteRule(state.Policy.ValueString(), state.ID.ValueString()) })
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

func configure(data any, diags interface{ AddError(string, string) }) *mockapi.Client {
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
