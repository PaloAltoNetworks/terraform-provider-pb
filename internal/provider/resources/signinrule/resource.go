// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// Label names the rule in diagnostics.
const Label = "Sign-In Rule"

var (
	_ resource.Resource                = (*Resource)(nil)
	_ resource.ResourceWithConfigure   = (*Resource)(nil)
	_ resource.ResourceWithImportState = (*Resource)(nil)
)

func NewResource() resource.Resource { return &Resource{} }

// Resource owns the lifecycle: it reads the plan, sequences the calls, and
// writes state. The HTTP is in client.go and the conversions are in body.go and
// state.go, so what is left here is the sequencing — which is where anything
// specific to this rule belongs.
type Resource struct {
	client API
}

func (r *Resource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sign_in_rule"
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
	var plan gen.SignInRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := BodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id, err := r.client.Create(ctx, body)
	if err != nil {
		core.Failed(&resp.Diagnostics, "creating", Label, plan.Name.ValueString(), err)
		return
	}

	// The create response carries only {id}; re-read for the full object.
	api, err := r.client.Read(ctx, id)
	if err != nil {
		core.OrphanedAfterCreate(&resp.Diagnostics, Label, id, err)
		return
	}

	// Fold into the plan, not a zero model: positioning is write-only and
	// survives only by being carried over.
	state := StateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	core.SetState(ctx, &resp.State, &state, Label, "create", &resp.Diagnostics)
}

func (r *Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var current gen.SignInRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := current.Id.ValueString()
	api, err := r.client.Read(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		core.DropFromState(ctx, &resp.State, Label, id)
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, id, err)
		return
	}

	state := StateFromAPI(ctx, api, current, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, current gen.SignInRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := BodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// The id comes from prior state: it is Computed, so the plan may carry it as
	// unknown, and an update cannot change it.
	id := current.Id.ValueString()
	if err := r.client.Update(ctx, id, body); err != nil {
		core.Failed(&resp.Diagnostics, "updating", Label, id, err)
		return
	}

	api, err := r.client.Read(ctx, id)
	if err != nil {
		core.StaleAfterUpdate(&resp.Diagnostics, Label, id, err)
		return
	}

	state := StateFromAPI(ctx, api, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	core.SetState(ctx, &resp.State, &state, Label, "update", &resp.Diagnostics)
}

func (r *Resource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var current gen.SignInRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := current.Id.ValueString()
	err := r.client.Delete(ctx, id)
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

// ImportIgnores lists what an import cannot recover; the import acceptance test
// reads it.
//
// positioning is a write-only placement directive: the API accepts it and never
// returns it. A managed rule keeps it because StateFromAPI folds into the plan,
// but an import has no plan to fold into. What the import does recover is
// priority, the observable result of the positioning.
func ImportIgnores() []string { return []string{"positioning"} }

func (r *Resource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Nothing to merge against on create, and nothing to merge into on destroy.
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	merged, err := deepMerge(req.State.Raw, req.Plan.Raw)
	if err != nil {
		resp.Diagnostics.AddError("Merging plan with prior state", err.Error())
		return
	}
	resp.Plan.Raw = merged
}

// deepMerge returns the plan with every unknown replaced by whatever prior
// state holds at the same position, at any depth.
//
// It walks the raw values rather than the model because the generated value
// types cannot be reassembled from outside their package, and because the raw
// values are the one representation that is uniform all the way down.
//
// Null is not unknown and is left alone: null means the configuration cleared
// the attribute, and substituting state would make it impossible to unset
// anything.
func deepMerge(state, plan tftypes.Value) (tftypes.Value, error) {
	if !plan.IsKnown() {
		return state, nil
	}
	if plan.IsNull() || state.IsNull() || !state.IsKnown() {
		return plan, nil
	}

	typ := plan.Type()

	switch {
	// Keyed collections: recurse where both sides carry the same key, and take
	// the plan's own for a key state does not have.
	case typ.Is(tftypes.Object{}), typ.Is(tftypes.Map{}):
		var planAttrs, stateAttrs map[string]tftypes.Value
		if err := plan.As(&planAttrs); err != nil {
			return plan, err
		}
		if err := state.As(&stateAttrs); err != nil {
			return plan, err
		}

		merged := make(map[string]tftypes.Value, len(planAttrs))
		for name, planAttr := range planAttrs {
			stateAttr, ok := stateAttrs[name]
			if !ok {
				merged[name] = planAttr
				continue
			}
			m, err := deepMerge(stateAttr, planAttr)
			if err != nil {
				return plan, err
			}
			merged[name] = m
		}
		return newValue(typ, merged)

	// Ordered collections: position is the only correspondence there is, so a
	// plan longer than state keeps its surplus elements as they are.
	case typ.Is(tftypes.List{}), typ.Is(tftypes.Tuple{}):
		var planEls, stateEls []tftypes.Value
		if err := plan.As(&planEls); err != nil {
			return plan, err
		}
		if err := state.As(&stateEls); err != nil {
			return plan, err
		}

		merged := make([]tftypes.Value, 0, len(planEls))
		for i, planEl := range planEls {
			if i >= len(stateEls) {
				merged = append(merged, planEl)
				continue
			}
			m, err := deepMerge(stateEls[i], planEl)
			if err != nil {
				return plan, err
			}
			merged = append(merged, m)
		}
		return newValue(typ, merged)

	// Primitives have nothing below them, and a set's elements have no position
	// to match on — an unknown element there stays unknown.
	default:
		return plan, nil
	}
}

// newValue is tftypes.NewValue with its panic turned into an error.
func newValue(typ tftypes.Type, val any) (tftypes.Value, error) {
	if err := tftypes.ValidateValue(typ, val); err != nil {
		return tftypes.Value{}, err
	}
	return tftypes.NewValue(typ, val), nil
}
