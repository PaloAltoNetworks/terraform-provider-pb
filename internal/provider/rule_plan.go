// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// positioning and priority pinning, shared by the four rule resources and the
// four section resources.
//
// Both are server-assigned and neither is returned in a form Terraform can settle
// on its own. positioning is write-only, so the API never echoes it; priority is
// recomputed whenever the entity moves.
//
// This used to do much more. Every Computed attribute with a null configuration
// was being marked unknown by the framework (MarkComputedNilsAsUnknown) and never
// filled in, so the plan never settled, and whole subtrees were pinned to prior
// state to absorb it. That was treating a symptom: the marking only runs when the
// proposed plan already differs from prior state, and the difference came from
// attributes the generator declared Required that the server actually supplies.
// soften_conditionally_required.py fixes those at the schema, and the subtree
// pinning is gone with them.
//
// What is left is deliberately narrow. Pinning replaces unknowns with prior state,
// which is a lie whenever the server would have recomputed the value -- and for
// anything inside a control it would, since changing one field can change its
// siblings. positioning and priority are safe because positioning is never
// computed at all, and priority is pinned only while positioning says the entity
// is staying put.

// positioning and priority behave the same way on every rule and section, so they
// are handled here rather than repeated in each resource's pinned set.
const (
	positioningAttr = "positioning"
	priorityAttr    = "priority"
)

// pinUnknownsToPriorState replaces unknowns in the plan with their prior state
// values, for the named subtrees plus positioning and priority.
//
// label names the resource in any diagnostic, e.g. "Security Rule".
func pinUnknownsToPriorState(
	req resource.ModifyPlanRequest,
	resp *resource.ModifyPlanResponse,
	label string,
) {
	// Null state is a create and null plan is a destroy; neither has a prior value
	// to pin to.
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	// priority is server-assigned and recomputed when the entity moves, so it can
	// only be pinned while the entity is staying put. A move is requested through
	// positioning, so an unchanged positioning means an unchanged priority; pinning
	// it then is what lets an otherwise no-op plan come out empty. When positioning
	// does change, priority is left unknown and the server decides.
	//
	// positioning is Optional+Computed, so the framework marks it unknown when the
	// configuration and prior state are both null — an entity that has never been
	// positioned. Pinning it back to that null is what stops it reading as a move
	// and leaving priority unknown on every subsequent update.
	//
	// An unknown positioning over a non-null prior is the opposite case: a real
	// move to a destination Terraform has not resolved yet, such as an anchor id
	// that is another resource's computed attribute. That must stay unknown, or
	// priority gets pinned to a value the server is about to reassign.
	pinPositioning := priorIsNull(req.State.Raw, positioningAttr)

	planned, err := tftypes.Transform(req.Plan.Raw, func(p *tftypes.AttributePath, planned tftypes.Value) (tftypes.Value, error) {
		return pinPath(req.State.Raw, p, planned, func(root string) bool {
			return root == positioningAttr && pinPositioning
		})
	})
	if err != nil {
		resp.Diagnostics.AddError(
			"Error building "+label+" plan",
			"Could not anchor unknown values to prior state: "+err.Error(),
		)
		return
	}

	if positioningUnchanged(planned, req.State.Raw) {
		planned, err = tftypes.Transform(planned, func(p *tftypes.AttributePath, plannedValue tftypes.Value) (tftypes.Value, error) {
			return pinPath(req.State.Raw, p, plannedValue, func(root string) bool {
				return root == priorityAttr
			})
		})
		if err != nil {
			resp.Diagnostics.AddError(
				"Error building "+label+" plan",
				"Could not anchor priority to prior state: "+err.Error(),
			)
			return
		}
	}

	resp.Plan.Raw = planned
}

// pinPath is the body of the Transform callback: replace an unknown whose root
// attribute is pinned with whatever prior state holds at the same path.
//
// Transform visits every node children before parents, and an unknown parent is a
// leaf — its children are never visited — so a pinned subtree is substituted
// whole, at its highest unknown node.
func pinPath(
	state tftypes.Value,
	p *tftypes.AttributePath,
	planned tftypes.Value,
	isPinned func(root string) bool,
) (tftypes.Value, error) {
	// Only unknowns are candidates. Anything the practitioner configured, or
	// Terraform already resolved, is left exactly as it is. Note that null counts
	// as known, so a null the practitioner set is never overwritten.
	if planned.IsKnown() {
		return planned, nil
	}
	root := pathRoot(p)
	if root == "" || !isPinned(root) {
		return planned, nil
	}
	prior, ok := priorValueAt(state, p, planned.Type())
	if !ok {
		return planned, nil
	}
	return prior, nil
}

// priorValueAt returns the value stored at path in prior state, and whether it
// can stand in for a planned value of wantType.
//
// It reports false rather than an error in three cases, none of which is a
// failure: the path does not exist in prior state, the walk returned something
// other than a value, or the stored value has a different type from the planned
// one. The last guards against state that predates a schema change — substituting
// a String where the plan expects an Object would build an invalid plan and fail
// somewhere far less obvious than here. In every case the caller leaves the
// attribute unknown and lets the server decide.
//
// A null prior is a perfectly good substitute, and is the case this whole
// mechanism exists for: the GET omitted the field, so state holds null, and null
// is a known value that lets the plan settle.
func priorValueAt(state tftypes.Value, p *tftypes.AttributePath, wantType tftypes.Type) (tftypes.Value, bool) {
	found, remaining, err := tftypes.WalkAttributePath(state, p)
	if err != nil || len(remaining.Steps()) > 0 {
		return tftypes.Value{}, false
	}
	value, ok := found.(tftypes.Value)
	if !ok {
		return tftypes.Value{}, false
	}
	if !value.Type().Equal(wantType) {
		return tftypes.Value{}, false
	}
	return value, true
}

// positioningUnchanged reports whether the plan leaves positioning exactly as
// state holds it. positioning is write-only — the API never returns it — so state
// carries whatever was last configured, and an equal value means no move was
// requested.
func positioningUnchanged(plan, state tftypes.Value) bool {
	p := tftypes.NewAttributePath().WithAttributeName(positioningAttr)

	planned, remaining, err := tftypes.WalkAttributePath(plan, p)
	if err != nil || len(remaining.Steps()) > 0 {
		return false
	}
	prior, remaining, err := tftypes.WalkAttributePath(state, p)
	if err != nil || len(remaining.Steps()) > 0 {
		return false
	}

	plannedValue, ok := planned.(tftypes.Value)
	if !ok {
		return false
	}
	priorValue, ok := prior.(tftypes.Value)
	if !ok {
		return false
	}
	// An unknown positioning that survived pinning is a move whose destination is
	// not yet resolved.
	if !plannedValue.IsKnown() {
		return false
	}
	return plannedValue.Equal(priorValue)
}

// priorIsNull reports whether prior state holds a null at the named top-level
// attribute. A missing or undecodable path counts as not null, which leaves the
// caller on the conservative branch.
func priorIsNull(state tftypes.Value, name string) bool {
	found, remaining, err := tftypes.WalkAttributePath(state, tftypes.NewAttributePath().WithAttributeName(name))
	if err != nil || len(remaining.Steps()) > 0 {
		return false
	}
	value, ok := found.(tftypes.Value)
	if !ok {
		return false
	}
	return value.IsNull()
}

// pathRoot returns the path's first attribute name, or "" for the empty path or a
// path that does not start with one.
func pathRoot(p *tftypes.AttributePath) string {
	steps := p.Steps()
	if len(steps) == 0 {
		return ""
	}
	name, ok := steps[0].(tftypes.AttributeName)
	if !ok {
		return ""
	}
	return string(name)
}

var (
	_ resource.ResourceWithModifyPlan = &accessDataRuleResource{}
	_ resource.ResourceWithModifyPlan = &securityRuleResource{}
	_ resource.ResourceWithModifyPlan = &customizationRuleResource{}
	_ resource.ResourceWithModifyPlan = &signInRuleResource{}
	_ resource.ResourceWithModifyPlan = &securitySectionResource{}
	_ resource.ResourceWithModifyPlan = &signInSectionResource{}
	_ resource.ResourceWithModifyPlan = &customizationSectionResource{}
	_ resource.ResourceWithModifyPlan = &accessAndDataSectionResource{}
)

func (r *accessDataRuleResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Access and Data Rule")
}

func (r *securityRuleResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Security Rule")
}

func (r *customizationRuleResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Customization Rule")
}

func (r *signInRuleResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Sign-In Rule")
}

func (r *securitySectionResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Security Section")
}

func (r *signInSectionResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Sign-In Section")
}

func (r *customizationSectionResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Customization Section")
}

func (r *accessAndDataSectionResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Access and Data Section")
}
