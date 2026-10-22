// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package optiona is option A: one orderpoc_policy_a resource owns a whole
// policy, and its order is the order the blocks are written in.
package optiona

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
)

// Private state key holding the ids this resource created or adopted. An item
// in the live policy that is not among them was made outside Terraform.
const privateManaged = "managed_ids"

var (
	_ resource.ResourceWithConfigure      = &policyResource{}
	_ resource.ResourceWithModifyPlan     = &policyResource{}
	_ resource.ResourceWithValidateConfig = &policyResource{}
	_ resource.ResourceWithImportState    = &policyResource{}
)

type policyResource struct{ client *mockapi.Client }

func NewPolicyResource() resource.Resource { return &policyResource{} }

func (r *policyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy_a"
}

// required is false for the rule block directly under item: the framework
// enforces Required inside a SingleNestedBlock even when the block is absent,
// so there the presence checks happen in ValidateConfig instead.
func ruleBlockAttributes(required bool) map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"id": schema.StringAttribute{
			MarkdownDescription: "Server-assigned id, kept across edits and moves by matching on `name`.",
			Computed:            true,
		},
		"name": schema.StringAttribute{
			MarkdownDescription: "Unique within the policy; it is the rule's identity, so renaming a rule replaces it.",
			Required:            required,
			Optional:            !required,
		},
		"description": schema.StringAttribute{Optional: true},
		"enabled": schema.BoolAttribute{
			MarkdownDescription: "Defaults to `true`.",
			Optional:            true,
			Computed:            true,
		},
		"action": schema.StringAttribute{
			MarkdownDescription: "`allow` or `block`.",
			Required:            required,
			Optional:            !required,
		},
	}
}

func (r *policyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Option A: one resource owns a whole policy. Each `item` block holds exactly one " +
			"`rule` or `section`, and the policy evaluates them in the order they are written.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "Policy name.",
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
		},
		Blocks: map[string]schema.Block{
			"item": schema.ListNestedBlock{
				MarkdownDescription: "One entry of the policy, in evaluation order.",
				NestedObject: schema.NestedBlockObject{
					Blocks: map[string]schema.Block{
						"rule": schema.SingleNestedBlock{Attributes: ruleBlockAttributes(false)},
						"section": schema.SingleNestedBlock{
							Attributes: map[string]schema.Attribute{
								"id": schema.StringAttribute{
									MarkdownDescription: "Server-assigned id, kept by matching on `name`.",
									Computed:            true,
								},
								"name": schema.StringAttribute{
									MarkdownDescription: "Unique among the policy's sections; it is the section's identity.",
									Optional:            true,
								},
								"description": schema.StringAttribute{Optional: true},
							},
							Blocks: map[string]schema.Block{
								"rule": schema.ListNestedBlock{
									MarkdownDescription: "The section's rules, in evaluation order.",
									NestedObject:        schema.NestedBlockObject{Attributes: ruleBlockAttributes(true)},
								},
							},
						},
					},
				},
			},
		},
	}
}

func (r *policyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*mockapi.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("got %T", req.ProviderData))
		return
	}
	r.client = c
}

// ValidateConfig catches every structural mistake at plan time: everything a
// policy holds is in this one resource, so nothing has to wait for apply.
func (r *policyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var items types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("item"), &items)...)
	if resp.Diagnostics.HasError() || items.IsUnknown() {
		return
	}
	// Fails only when a nested block list is itself unknown (a dynamic block
	// over an unknown collection); validation then waits for a later plan.
	var cfg policyModel
	if d := req.Config.Get(ctx, &cfg); d.HasError() {
		return
	}

	ruleSeen := map[string]bool{}
	sectionSeen := map[string]bool{}
	missing := func(p path.Path, what string) {
		resp.Diagnostics.AddAttributeError(p, "Missing required argument", "The argument \""+what+"\" is required.")
	}
	checkRule := func(p path.Path, rm ruleModel) {
		if rm.Name.IsNull() {
			missing(p.AtName("name"), "name")
		}
		if rm.Action.IsNull() {
			missing(p.AtName("action"), "action")
		}
		if !rm.Name.IsUnknown() && !rm.Name.IsNull() {
			n := rm.Name.ValueString()
			if ruleSeen[n] {
				resp.Diagnostics.AddAttributeError(p.AtName("name"), "Duplicate rule name",
					fmt.Sprintf("Rule names are the rules' identity and must be unique in the policy; %q appears more than once.", n))
			}
			ruleSeen[n] = true
		}
		if a := rm.Action; !a.IsUnknown() && !a.IsNull() && a.ValueString() != "allow" && a.ValueString() != "block" {
			resp.Diagnostics.AddAttributeError(p.AtName("action"), "Invalid action",
				fmt.Sprintf("action must be \"allow\" or \"block\", got %q.", a.ValueString()))
		}
	}
	for i, it := range cfg.Item {
		p := path.Root("item").AtListIndex(i)
		switch {
		case it.Rule != nil && it.Section != nil, it.Rule == nil && it.Section == nil:
			resp.Diagnostics.AddAttributeError(p, "Invalid item",
				"Each item block must contain exactly one rule block or one section block.")
		case it.Rule != nil:
			checkRule(p.AtName("rule"), *it.Rule)
		default:
			sp := p.AtName("section")
			if it.Section.Name.IsNull() {
				missing(sp.AtName("name"), "name")
			}
			if !it.Section.Name.IsUnknown() && !it.Section.Name.IsNull() {
				n := it.Section.Name.ValueString()
				if sectionSeen[n] {
					resp.Diagnostics.AddAttributeError(sp.AtName("name"), "Duplicate section name",
						fmt.Sprintf("Section names are the sections' identity and must be unique; %q appears more than once.", n))
				}
				sectionSeen[n] = true
			}
			for j, rm := range it.Section.Rule {
				checkRule(sp.AtName("rule").AtListIndex(j), rm)
			}
		}
	}
}

// ModifyPlan does two things:
//
//   - Keeps ids. A list is matched by index, so the framework cannot tell that
//     the rule now at index 3 is the one that was at index 2; matching by name
//     gives every kept rule its old id and leaves only new ones unknown.
//   - Enforces full ownership. A rule or section someone made outside
//     Terraform is in the refreshed state but not in managed_ids; unless the
//     configuration now declares it, the plan fails naming it rather than
//     quietly planning to delete it.
func (r *policyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var items types.List
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("item"), &items)...)
	if resp.Diagnostics.HasError() || items.IsUnknown() {
		return
	}
	var plan policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var state *policyModel
	if !req.State.Raw.IsNull() {
		state = &policyModel{}
		resp.Diagnostics.Append(req.State.Get(ctx, state)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	ruleIDs, sectionIDs := map[string]string{}, map[string]string{}
	if state != nil {
		for _, it := range state.Item {
			if it.Rule != nil {
				ruleIDs[it.Rule.Name.ValueString()] = it.Rule.ID.ValueString()
				continue
			}
			sectionIDs[it.Section.Name.ValueString()] = it.Section.ID.ValueString()
			for _, rm := range it.Section.Rule {
				ruleIDs[rm.Name.ValueString()] = rm.ID.ValueString()
			}
		}
	}
	fill := func(rm *ruleModel) {
		if rm.Enabled.IsUnknown() {
			rm.Enabled = types.BoolValue(true)
		}
		rm.ID = types.StringUnknown()
		if id, ok := ruleIDs[rm.Name.ValueString()]; ok && !rm.Name.IsUnknown() {
			rm.ID = types.StringValue(id)
		}
	}
	for i := range plan.Item {
		if plan.Item[i].Rule != nil {
			fill(plan.Item[i].Rule)
			continue
		}
		s := plan.Item[i].Section
		s.ID = types.StringUnknown()
		if id, ok := sectionIDs[s.Name.ValueString()]; ok && !s.Name.IsUnknown() {
			s.ID = types.StringValue(id)
		}
		for j := range s.Rule {
			fill(&s.Rule[j])
		}
	}
	if plan.ID.IsUnknown() {
		plan.ID = plan.Name
	}

	if state != nil {
		managed := map[string]bool{}
		for _, id := range readManaged(ctx, req.Private, &resp.Diagnostics) {
			managed[id] = true
		}
		planned := map[string]bool{}
		for _, id := range plan.ids() {
			planned[id] = true
		}
		var strays []string
		for _, it := range state.Item {
			check := func(kind, id, name string) {
				if !managed[id] && !planned[id] {
					strays = append(strays, fmt.Sprintf("%s %q (%s)", kind, name, id))
				}
			}
			if it.Rule != nil {
				check("rule", it.Rule.ID.ValueString(), it.Rule.Name.ValueString())
				continue
			}
			check("section", it.Section.ID.ValueString(), it.Section.Name.ValueString())
			for _, rm := range it.Section.Rule {
				check("rule", rm.ID.ValueString(), rm.Name.ValueString())
			}
		}
		if len(strays) > 0 {
			resp.Diagnostics.AddError("Policy has items this configuration does not declare",
				"This resource owns the whole policy, and these were added outside Terraform:\n  "+
					strings.Join(strays, "\n  ")+
					"\nAdd them to the configuration where they belong (matched by name), or delete them in the UI.")
			return
		}
	}

	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

func (r *policyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applyAndRead(ctx, plan, nil, &resp.State, resp.Private, &resp.Diagnostics)
}

func (r *policyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applyAndRead(ctx, plan, &prior, &resp.State, resp.Private, &resp.Diagnostics)
}

type privateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

type stateSetter interface {
	Set(ctx context.Context, val any) diag.Diagnostics
}

func (r *policyResource) applyAndRead(ctx context.Context, plan policyModel, prior *policyModel, state stateSetter, private privateSetter, diags *diag.Diagnostics) {
	name := plan.Name.ValueString()
	err := apply(r.client, name, plan, prior)
	// Read back even on failure: whatever did get applied belongs in state,
	// or the next plan would not know about it.
	live, rerr := policytree.Read(r.client, name)
	if rerr != nil {
		diags.AddError("Reading policy after apply", rerr.Error())
		return
	}
	got := modelFromPolicy(live)
	diags.Append(state.Set(ctx, &got)...)
	diags.Append(writeManaged(ctx, private, got.ids())...)
	if err != nil {
		diags.AddError("Applying policy "+name, err.Error())
	}
}

func (r *policyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	live, err := policytree.Read(r.client, state.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Reading policy", err.Error())
		return
	}
	got := modelFromPolicy(live)
	resp.Diagnostics.Append(resp.State.Set(ctx, &got)...)
}

func (r *policyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := deleteManaged(r.client, state.Name.ValueString(), state); err != nil {
		resp.Diagnostics.AddError("Deleting policy contents", err.Error())
	}
}

// ImportState adopts the whole policy: every item in it becomes managed.
func (r *policyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	live, err := policytree.Read(r.client, req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Reading policy", err.Error())
		return
	}
	got := modelFromPolicy(live)
	resp.Diagnostics.Append(resp.State.Set(ctx, &got)...)
	resp.Diagnostics.Append(writeManaged(ctx, resp.Private, got.ids())...)
}

type privateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

func readManaged(ctx context.Context, p privateGetter, diags *diag.Diagnostics) []string {
	raw, d := p.GetKey(ctx, privateManaged)
	diags.Append(d...)
	if len(raw) == 0 {
		return nil
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		diags.AddError("Corrupt private state", err.Error())
	}
	return ids
}

func writeManaged(ctx context.Context, p privateSetter, ids []string) diag.Diagnostics {
	raw, err := json.Marshal(ids)
	if err != nil {
		var d diag.Diagnostics
		d.AddError("Encoding private state", err.Error())
		return d
	}
	return p.SetKey(ctx, privateManaged, raw)
}
