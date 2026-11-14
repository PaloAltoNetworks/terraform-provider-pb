// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/accessanddatarule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// Label names the resource in diagnostics.
const Label = "Access-and-Data Section"

var (
	_ resource.Resource                   = (*Resource)(nil)
	_ resource.ResourceWithConfigure      = (*Resource)(nil)
	_ resource.ResourceWithImportState    = (*Resource)(nil)
	_ resource.ResourceWithModifyPlan     = (*Resource)(nil)
	_ resource.ResourceWithValidateConfig = (*Resource)(nil)
)

func NewResource() resource.Resource { return &Resource{} }

// Resource owns a section and the rules in it. The section's own calls are in client.go. Everything about
// the rules, planning, writing, ordering and reading them, is the engine in internal/provider/shared and
// the rule adapter in accessanddatarule: what is left here is the sequencing around them.
type Resource struct {
	api  API
	http *client.Client
}

func (r *Resource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_and_data_section"
}

func (r *Resource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = Schema(ctx)
}

func (r *Resource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
	if !ok {
		return
	}
	r.api = API{http: c}
	r.http = c
}

// discardPrivate is the private state of a call that has none to keep, such as a delete.
type discardPrivate struct{}

func (discardPrivate) SetKey(context.Context, string, []byte) diag.Diagnostics { return nil }

var errNoSections = errors.New("a section resource owns the rules of one section, not other sections")

// ruleAdapter writes what a section holds: its rules. It never has sections to write.
type ruleAdapter struct{ shared.RuleWriter }

func (ruleAdapter) CreateSection(context.Context, shared.OrderNode) (string, error) {
	return "", errNoSections
}
func (ruleAdapter) UpdateSection(context.Context, shared.OrderNode, string) error {
	return errNoSections
}
func (ruleAdapter) DeleteSection(context.Context, string) error { return errNoSections }

// target is the policy and what it takes to write the rules of this section to it. private is where the
// rules' records of what was applied are kept.
func (r *Resource) target(private core.PrivateSetter) (shared.OrderTarget, *accessanddatarule.Writer) {
	writer := accessanddatarule.NewInline(r.http).Writer(private)
	return shared.OrderTarget{
		Policy:  policy,
		API:     shared.NewPolicyAPI(r.http, shared.AccessAndDataPath),
		Adapter: ruleAdapter{writer},
	}, writer
}

func display(name types.String) string {
	return fmt.Sprintf("%s %q", "pb_access_and_data_section", name.ValueString())
}

// ValidateConfig checks the rules on their own: their order, their names and positions, and each rule's own
// checks. Runs offline, before Configure, so nothing here may call the API.
func (r *Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var rules types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("rules"), &rules)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(shared.ValidateOrderRules(rules)...)
	for i, v := range rules.Elements() {
		if rule, ok := v.(types.Object); ok {
			resp.Diagnostics.Append(accessanddatarule.ValidateInline(ctx, path.Root("rules").AtListIndex(i), rule)...)
		}
	}
}

// ModifyPlan plans the rules: each is planned from the server's dry run, or from its prior content when it
// has not changed, and what the plan shows is `placements`, one entry per rule keyed by its tf_name.
func (r *Resource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	r.modifyPlan(ctx, req, resp, req.Private)
}

func (r *Resource) modifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse, private core.PrivateGetter) {
	if req.Plan.Raw.IsNull() || r.http == nil {
		return
	}
	var plan, state Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	var rules types.List
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("rules"), &rules)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(shared.RequirePolicyManagement(r.http, policy, shared.ManageSections, display(plan.Name))...)
	if resp.Diagnostics.HasError() || rules.IsUnknown() {
		return
	}

	existing := !req.State.Raw.IsNull()
	if existing {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	prior := shared.IndexPlacements(state.Placements)
	nodes, complete := shared.BuildOrderNodes(shared.ParseOrderRules(rules), "", prior.Carry)

	inline := accessanddatarule.NewInline(r.http)
	empty := types.ObjectNull(accessanddatarule.ContentType(ctx).AttrTypes)
	for i := range nodes {
		request := accessanddatarule.PlanRequest{Name: nodes[i].Name, Config: nodes[i].Element.Object, Prior: empty, Private: private}
		if it, ok := prior.ByID[nodes[i].ResolvedID()]; ok && !it.Content.IsNull() {
			request.Prior, request.PriorID = it.Content, it.ID
		}
		content, diags := inline.Plan(ctx, request)
		resp.Diagnostics.Append(diags...)
		nodes[i].Content = content
	}
	if resp.Diagnostics.HasError() {
		return
	}

	if existing {
		resp.Diagnostics.Append(shared.WarnStrays(shared.OrderStrays(state.Unlisted, shared.PlannedIDs(nodes)), display(plan.Name))...)
	}
	// After this apply the section holds exactly the rules it lists: the others are deleted.
	plan.Placements = placementTypes(ctx).PlacementsOf(nodes, complete)
	plan.Unlisted = shared.EmptyUnlisted()
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// nodes resolves the rules of the configuration against what the prior state placed, and gives each the
// content the plan gave it.
func (r *Resource) nodes(ctx context.Context, config tfsdk.Config, planned types.Map, prior shared.PlacementIndex) ([]shared.OrderNode, diag.Diagnostics) {
	var diags diag.Diagnostics
	var rules types.List
	diags.Append(config.GetAttribute(ctx, path.Root("rules"), &rules)...)
	if diags.HasError() {
		return nil, diags
	}
	nodes, complete := shared.BuildOrderNodes(shared.ParseOrderRules(rules), "", prior.Carry)
	if !complete {
		diags.AddError("Rules are not fully known", "Every rule needs its tf_name and position at apply time.")
		return nil, diags
	}
	for i := range nodes {
		entry, ok := planned.Elements()[nodes[i].Name].(types.Object)
		content, hasContent := types.Object{}, false
		if ok {
			content, hasContent = entry.Attributes()["content"].(types.Object)
		}
		if !hasContent {
			diags.AddError("The plan has no content for a rule", fmt.Sprintf("rule %q was not planned: this is a provider bug.", nodes[i].Name))
			return nil, diags
		}
		nodes[i].Content = content
	}
	return nodes, diags
}

func (r *Resource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp, resp.Private)
}

// create takes the private state as an interface because the framework's own type cannot be built in a test.
func (r *Resource) create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse, private core.PrivateSetter) {
	var plan Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	none := shared.IndexPlacements(types.MapNull(placementTypes(ctx).Placement))
	nodes, diags := r.nodes(ctx, req.Config, plan.Placements, none)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// A new section goes to the bottom of the policy, above the default rule: the rules inside it must not
	// outrank the ones that are already there.
	body := BodyFromPlan(ctx, plan, &resp.Diagnostics)
	body.Positioning = &Positioning{Target: PositioningTarget{Position: "bottom"}}
	unlock := shared.LockPolicy(policy)
	id, err := r.api.Create(ctx, body)
	unlock()
	if err != nil {
		core.Failed(&resp.Diagnostics, "creating", Label, "", err)
		return
	}

	section, err := r.api.Read(ctx, id)
	if err != nil {
		core.OrphanedAfterCreate(&resp.Diagnostics, Label, id, err)
		return
	}
	state := StateFromAPI(ctx, section, plan, &resp.Diagnostics)

	target, writer := r.target(private)
	applied, err := shared.ApplyOrder(ctx, target, id, display(plan.Name), nodes, none, nil)
	resp.Diagnostics.Append(writer.Diagnostics()...)
	if err != nil {
		// What was created is kept in the state, which Terraform marks tainted, so that the next apply deletes it.
		state.Placements = placementTypes(ctx).PlacementsOf(created(applied), true)
		state.Unlisted = shared.EmptyUnlisted()
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
		core.Failed(&resp.Diagnostics, "creating the rules of", Label, id, err)
		return
	}
	state.Placements = placementTypes(ctx).PlacementsOf(applied, true)
	state.Unlisted = shared.EmptyUnlisted()
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// created is the nodes that have an id: what an apply that failed left in the section.
func created(nodes []shared.OrderNode) []shared.OrderNode {
	var out []shared.OrderNode
	for _, n := range nodes {
		if n.ResolvedID() != "" {
			out = append(out, n)
		}
	}
	return out
}

func (r *Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.read(ctx, req, resp, resp.Private)
}

func (r *Resource) read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse, private core.PrivateState) {
	var current Model
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := current.Id.ValueString()
	section, err := r.api.Read(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		core.DropFromState(ctx, &resp.State, Label, id)
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, id, err)
		return
	}

	tree, err := shared.ReadLiveTree(ctx, shared.NewPolicyAPI(r.http, shared.AccessAndDataPath))
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading the policy of", Label, id, err)
		return
	}
	if tree.Section(id) == nil {
		core.DropFromState(ctx, &resp.State, Label, id)
		return
	}

	state := StateFromAPI(ctx, section, current, &resp.Diagnostics)
	prior := shared.IndexPlacements(current.Placements)
	inline := accessanddatarule.NewInline(r.http)
	empty := types.ObjectNull(accessanddatarule.ContentType(ctx).AttrTypes)
	readRule := func(ruleID string) (types.Object, error) {
		request := accessanddatarule.ReadRequest{ID: ruleID, Name: ruleID, Prior: empty, Private: private}
		if it, ok := prior.ByID[ruleID]; ok {
			request.Name = it.Name
			if !it.Content.IsNull() {
				request.Prior = it.Content
			}
		}
		content, diags := inline.Read(ctx, request)
		if diags.HasError() {
			return content, errors.New(diags.Errors()[0].Detail())
		}
		resp.Diagnostics.Append(diags...)
		return content, nil
	}
	placements, unlisted, err := placementTypes(ctx).FromLive(tree, id, current.Placements, readRule)
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading the rules of", Label, id, err)
		return
	}
	state.Placements, state.Unlisted = placements, unlisted
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp, resp.Private)
}

func (r *Resource) update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse, private core.PrivateSetter) {
	var plan, current Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}
	prior := shared.IndexPlacements(current.Placements)
	nodes, diags := r.nodes(ctx, req.Config, plan.Placements, prior)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The id comes from prior state: it is Computed, so the plan may carry it as unknown, and an update
	// cannot change it.
	id := current.Id.ValueString()
	if !plan.Name.Equal(current.Name) {
		unlock := shared.LockPolicy(policy)
		err := r.api.Update(ctx, id, BodyFromPlan(ctx, plan, &resp.Diagnostics))
		unlock()
		if err != nil {
			core.Failed(&resp.Diagnostics, "updating", Label, id, err)
			return
		}
	}

	gone := shared.OrderStrays(current.Unlisted, shared.PlannedIDs(nodes))
	target, writer := r.target(private)
	applied, err := shared.ApplyOrder(ctx, target, id, display(plan.Name), nodes, prior, gone)
	resp.Diagnostics.Append(writer.Diagnostics()...)
	if err != nil {
		core.Failed(&resp.Diagnostics, "updating the rules of", Label, id, err)
		return
	}

	section, err := r.api.Read(ctx, id)
	if err != nil {
		core.StaleAfterUpdate(&resp.Diagnostics, Label, id, err)
		return
	}
	state := StateFromAPI(ctx, section, plan, &resp.Diagnostics)
	state.Placements = placementTypes(ctx).PlacementsOf(applied, true)
	state.Unlisted = shared.EmptyUnlisted()
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *Resource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var current Model
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The rules go first: the API does not delete a section that still holds rules.
	id := current.Id.ValueString()
	owned := shared.OwnedIDs(current.Placements, current.Unlisted)
	target, _ := r.target(discardPrivate{})
	if err := shared.DeleteOrderContents(ctx, target, id, owned); err != nil {
		core.Failed(&resp.Diagnostics, "deleting the rules of", Label, id, err)
		return
	}

	unlock := shared.LockPolicy(policy)
	err := r.api.Delete(ctx, id)
	unlock()
	if errors.Is(err, client.ErrNotFound) {
		return // already gone: the desired end state
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "deleting", Label, id, err)
	}
}

func (r *Resource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// ImportIgnores lists attributes an import cannot recover. There are none: the rules are write-only, and
// an import places every rule the section holds, keyed by its name.
func ImportIgnores() []string { return nil }
