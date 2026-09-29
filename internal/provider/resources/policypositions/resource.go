// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// Label names the resource in diagnostics.
const Label = "Policy Positions"

var (
	_ resource.Resource                   = (*Resource)(nil)
	_ resource.ResourceWithConfigure      = (*Resource)(nil)
	_ resource.ResourceWithImportState    = (*Resource)(nil)
	_ resource.ResourceWithValidateConfig = (*Resource)(nil)
)

func NewResource() resource.Resource { return &Resource{} }

// Create and Update both just apply the declared order: nothing is created.
//
// ImportState takes the policy type as its id and adopts every item in the
// policy. The managed subset is a Terraform-side idea, so there is nothing
// recording which ids someone chose — importing everything and deleting the
// blocks you do not want is the closest thing to it.
type Resource struct {
	client API
}

func (r *Resource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy_positions"
}

func (r *Resource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = Schema(ctx)
}

func (r *Resource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
	if !ok {
		return
	}
	r.client = API{http: c}
}

func (r *Resource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	positions, ok := r.apply(ctx, plan, &resp.Diagnostics)
	if !ok {
		return
	}
	core.SetState(ctx, &resp.State, &positions, Label, "create", &resp.Diagnostics)
}

func (r *Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan Model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	positions, ok := r.apply(ctx, plan, &resp.Diagnostics)
	if !ok {
		return
	}
	core.SetState(ctx, &resp.State, &positions, Label, "update", &resp.Diagnostics)
}

// The live order is fetched first to name a missing id before the API rejects
// the batch opaquely, to know each item's current container, and to skip the
// PATCH entirely when nothing has to move.
func (r *Resource) apply(ctx context.Context, plan Model, diags *diag.Diagnostics) (Model, bool) {
	policyType := plan.PolicyType.ValueString()

	live, err := r.client.ListOrder(ctx, policyType)
	if err != nil {
		core.Failed(diags, "reading", Label, policyType, err)
		return Model{}, false
	}

	body, ok := BodyFromPlan(ctx, plan, live, diags)
	if !ok {
		return Model{}, false
	}

	if !Converged(Items(plan), live) {
		moved, err := r.client.Move(ctx, policyType, body)
		if err != nil {
			core.Failed(diags, "reordering", Label, policyType, err)
			return Model{}, false
		}

		tflog.Debug(ctx, "reordered policy", map[string]any{
			"policy_type":                policyType,
			"move_operations_sent":       len(body.Moves),
			"affected_rules_or_sections": moved,
		})

		// Where they landed, not where they were asked to land.
		live, err = r.client.ListOrder(ctx, policyType)
		if err != nil {
			core.StaleAfterUpdate(diags, Label, policyType, err)
			return Model{}, false
		}
	}

	state := StateFromAPI(live, plan)
	state.Id = types.StringValue(policyType)
	return state, true
}

func (r *Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var current Model
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	policyType := current.PolicyType.ValueString()
	live, err := r.client.ListOrder(ctx, policyType)
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, policyType, err)
		return
	}

	state := StateFromAPI(live, current)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// A no-op: removing the resource stops Terraform managing the order. There is no
// earlier arrangement to restore.
func (r *Resource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}

func (r *Resource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	policyType := req.ID
	if !slices.Contains(PolicyTypes, policyType) {
		resp.Diagnostics.AddError(
			"Unknown policy type",
			fmt.Sprintf("Import the policy type, one of %s. Got %q.\n\n  terraform import %s.example sign-in",
				strings.Join(PolicyTypes, ", "), policyType, "pb_policy_positions"))
		return
	}

	live, err := r.client.ListOrder(ctx, policyType)
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, policyType, err)
		return
	}

	// The baseline rule cannot be moved, so importing it would produce a
	// configuration that fails on the first apply.
	baseline := TrailingBaselineID(live)

	state := Model{
		Id:         types.StringValue(policyType),
		PolicyType: types.StringValue(policyType),
	}
	sections := make(map[string]int) // section id -> index in state.Section

	for _, it := range live {
		if it.Id == baseline {
			continue
		}
		// The server's own number, not a synthetic one: priority mirrors the
		// API's position, and inventing a scale would show as a diff on a policy
		// nobody touched.
		entry := RuleModel{
			Priority: types.Int64Value(it.Position),
			Id:       types.StringValue(it.Id),
		}

		switch {
		case it.Type == TypeSection:
			sections[it.Id] = len(state.Section)
			state.Section = append(state.Section, SectionModel{Priority: entry.Priority, Id: entry.Id})
		case it.Section != nil:
			// The policy is in position order, so a section always precedes its
			// rules and the lookup cannot miss.
			if i, ok := sections[it.Section.Id]; ok {
				state.Section[i].Rule = append(state.Section[i].Rule, entry)
			}
		default:
			state.Rule = append(state.Rule, entry)
		}
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data Model

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}
	rulesAndSections := CombineRulesAndSections(data.Rule, data.Section)
	err := ValidateSequentialPriority(rulesAndSections)
	if err != nil {
		resp.Diagnostics.AddError(
			"Invalid priority",
			err.Error(),
		)
	}

}

func CombineRulesAndSections(rules []RuleModel, sections []SectionModel) []PolicyItem {
	rulesAndSections := make([]PolicyItem, 0, len(rules)+len(sections))
	for _, rule := range rules {
		rulesAndSections = append(rulesAndSections, PolicyItem{Type: "Rule", Position: rule.Priority.ValueInt64()})
	}
	for _, section := range sections {
		rulesAndSections = append(rulesAndSections, PolicyItem{Type: "Section", Position: section.Priority.ValueInt64()})
		for _, rule := range section.Rule {
			rulesAndSections = append(rulesAndSections, PolicyItem{Type: "Rule", Position: rule.Priority.ValueInt64()})
		}
	}
	return rulesAndSections
}

// ValidateSequentialPriority checks that priorities strictly range from 1 to N without gaps or duplicates.
func ValidateSequentialPriority(items []PolicyItem) error {
	n := int64(len(items))
	if n == 0 {
		return nil
	}

	seen := make([]bool, n+1) // 1-indexed slice to track seen priorities
	for _, item := range items {
		p := item.Position

		if p < 1 || p > n {
			return fmt.Errorf("invalid priority %d for item: must be between 1 and %d", p, n)
		}
		if seen[p] {
			return fmt.Errorf("duplicate priority %d found on %s", p, item.Type)
		}

		seen[p] = true
	}

	return nil
}
