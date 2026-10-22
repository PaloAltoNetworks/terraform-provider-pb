// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionb

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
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
	_ resource.ResourceWithConfigure      = &orderResource{}
	_ resource.ResourceWithModifyPlan     = &orderResource{}
	_ resource.ResourceWithValidateConfig = &orderResource{}
	_ resource.ResourceWithImportState    = &orderResource{}
)

type orderResource struct{ client *mockapi.Client }

func NewPolicyOrderResource() resource.Resource { return &orderResource{} }

type orderModel struct {
	ID       types.String `tfsdk:"id"`
	Policy   types.String `tfsdk:"policy"`
	Items    types.Map    `tfsdk:"items"`
	Order    types.List   `tfsdk:"order"`
	Unlisted types.Map    `tfsdk:"unlisted"`
}

func (r *orderResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy_order_b"
}

func (r *orderResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option B: the order of a policy's top level, which holds top-level rules and " +
			"sections. One per policy. Each section orders its own rules.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"policy": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"items":    membersAttr("top-level rule and section"),
			"order":    orderAttr(),
			"unlisted": unlistedAttr(),
		},
	}
}

func (r *orderResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configure(req.ProviderData, &resp.Diagnostics)
}

func (r *orderResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg orderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(validate(cfg.Items, cfg.Order, "items", "order")...)
}

func (m orderModel) display() string {
	return fmt.Sprintf("the top level of policy %q", m.Policy.ValueString())
}

func (r *orderResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan orderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Items.IsUnknown() || plan.Order.IsUnknown() {
		return
	}
	ids, _ := wanted(plan.Items, plan.Order)
	if !req.State.Raw.IsNull() {
		var state orderModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		resp.Diagnostics.Append(checkUnlisted(state.Unlisted, ids, state.display())...)
	}
	resp.Diagnostics.Append(checkClaims(r.client, "top:"+plan.Policy.ValueString(), plan.display(), ids)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.ID.IsUnknown() {
		plan.ID = plan.Policy
	}
	plan.Unlisted = types.MapValueMust(types.StringType, map[string]attr.Value{})
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func (r *orderResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan orderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.place(plan); err != nil {
		resp.Diagnostics.AddError("Ordering the top level", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *orderResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan orderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.place(plan); err != nil {
		resp.Diagnostics.AddError("Ordering the top level", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// place pulls the listed items to the top level in order. A listed rule that
// sits in a section moves out in the same batch.
func (r *orderResource) place(plan orderModel) error {
	policy := plan.Policy.ValueString()
	want, _ := wanted(plan.Items, plan.Order)
	layout, err := policytree.ReadLayout(r.client, policy)
	if err != nil {
		return err
	}
	if err := moveAll(r.client, policy, pullMoves(layout, "", want)); err != nil {
		return err
	}
	if layout, err = policytree.ReadLayout(r.client, policy); err != nil {
		return err
	}
	return verifyPlaced(layout, "", want, plan.display())
}

func (r *orderResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state orderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := r.readTop(state.Policy.ValueString(), labelsByID(state.Items))
	if err != nil {
		resp.Diagnostics.AddError("Reading policy order", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &got)...)
}

func (r *orderResource) readTop(policy string, labels map[string]string) (orderModel, error) {
	layout, err := policytree.ReadLayout(r.client, policy)
	if err != nil {
		return orderModel{}, err
	}
	live := containerOf(layout, "")
	if labels == nil {
		labels = importLabels(live)
	}
	m := orderModel{ID: types.StringValue(policy), Policy: types.StringValue(policy)}
	m.Items, m.Order, m.Unlisted = fromLive(live, labels)
	return m, nil
}

// Delete stops Terraform managing the order. Nothing moves: there is no
// earlier arrangement to restore.
func (r *orderResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {}

// ImportState takes the policy name. Labels come from item names.
func (r *orderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID == "" {
		resp.Diagnostics.AddAttributeError(path.Root("policy"), "Invalid import id", "Expected the policy name.")
		return
	}
	got, err := r.readTop(req.ID, nil)
	if err != nil {
		resp.Diagnostics.AddError("Reading policy order", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &got)...)
}
