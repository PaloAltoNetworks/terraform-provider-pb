// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// The GET for this resource omits fields rather than returning them null: which
// tracking fields come back depends on logLevel, and the same holds in the other
// control trees. An omitted field lands in state as null. For an Optional+Computed
// attribute with a null config and a null state, Terraform plans unknown — the
// provider is invited to supply a value, and never does. The plan therefore never
// settles: measured on a minimal rule, 19 such attributes mark the resource as
// updating, which in turn invalidates 13 computed attributes that do hold values.
//
// UseStateForUnknown is the usual fix, but as an attribute-level modifier it
// panics on these generated nested object types (ValueFromObject is strict about
// the concrete type it receives). Doing the same job once, at resource level, on
// the raw tftypes value sidesteps that.
//
// Scope is deliberate. Only the control trees below are pinned. priority, section
// and control_set are excluded because the server recomputes them — pinning
// priority reproduces the "inconsistent result after apply" bug already fixed on
// security_rule, where a rule that moves comes back with a different position than
// the plan promised.
//
// Cost of this approach: removing an attribute from configuration inside a pinned
// subtree plans as unknown and is pinned back to its prior value, so the removal
// does not take effect. That is the same trade UseStateForUnknown makes everywhere
// else, and it is preferable to a resource that can never reach a clean plan.
var accessDataPinnedSubtrees = map[string]bool{
	"access":               true,
	"applications":         true,
	"tracking":             true,
	"data_controls":        true,
	"login_controls":       true,
	"scope":                true,
	"authentication_state": true,

	// Server-assigned, but only ever changes when the practitioner moves the rule
	// via positioning — which is itself a known config change. Pinned because the
	// API returns them null for a rule in no section, and a null that arrives as
	// "absent" would otherwise keep the plan unsettled forever.
	"section":     true,
	"control_set": true,
}

var _ resource.ResourceWithModifyPlan = &accessDataRuleResource{}

func (r *accessDataRuleResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Null state is a create and null plan is a destroy; neither has a prior value
	// to pin to.
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	// priority is server-assigned and recomputed when the rule moves, so it can only
	// be pinned while the rule is staying put. A move is requested through
	// positioning, so an unchanged positioning means an unchanged priority; pinning
	// it then is what lets an otherwise no-op plan come out empty. When positioning
	// does change, priority is left unknown and the server decides.
	pinPriority := accessDataPositioningUnchanged(req)

	// Transform visits every node of the plan, children before parents, and
	// replaces each with whatever the callback returns. An unknown parent is a
	// leaf — its children are never visited — so a pinned subtree is substituted
	// whole, at its highest unknown node.
	planned, err := tftypes.Transform(req.Plan.Raw, func(p *tftypes.AttributePath, planned tftypes.Value) (tftypes.Value, error) {
		// Only unknowns are candidates. Anything the practitioner configured, or
		// Terraform already resolved, is left exactly as it is. Note that null
		// counts as known, so a null the practitioner set is never overwritten.
		if planned.IsKnown() {
			return planned, nil
		}
		if !shouldTakePriorValue(p, pinPriority) {
			return planned, nil
		}
		prior, ok := priorValueAt(req.State.Raw, p, planned.Type())
		if !ok {
			return planned, nil
		}
		return prior, nil
	})
	if err != nil {
		resp.Diagnostics.AddError(
			"Error building Access and Data Rule plan",
			"Could not anchor unknown control values to prior state: "+err.Error(),
		)
		return
	}

	resp.Plan.Raw = planned
}

// shouldTakePriorValue reports whether an unknown at this path should be replaced
// by its prior state value. The pinned control trees always are; priority only
// while the rule is staying put.
func shouldTakePriorValue(p *tftypes.AttributePath, pinPriority bool) bool {
	if accessDataPathIsPinned(p) {
		return true
	}
	return pinPriority && accessDataPathHasRoot(p, "priority")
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

// accessDataPositioningUnchanged reports whether the plan leaves positioning
// exactly as state holds it. positioning is write-only — the API never returns it
// — so state carries whatever was last configured, and an equal value means no
// move was requested.
func accessDataPositioningUnchanged(req resource.ModifyPlanRequest) bool {
	p := tftypes.NewAttributePath().WithAttributeName("positioning")

	planned, remaining, err := tftypes.WalkAttributePath(req.Plan.Raw, p)
	if err != nil || len(remaining.Steps()) > 0 {
		return false
	}
	prior, remaining, err := tftypes.WalkAttributePath(req.State.Raw, p)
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
	// An unknown positioning is a move whose destination is not yet resolved.
	if !plannedValue.IsKnown() {
		return false
	}
	return plannedValue.Equal(priorValue)
}

// accessDataPathIsPinned reports whether a path sits inside one of the pinned
// control trees. Only the first step matters: the whole subtree is pinned or none
// of it is.
func accessDataPathIsPinned(p *tftypes.AttributePath) bool {
	return accessDataPathRoot(p) != "" && accessDataPinnedSubtrees[accessDataPathRoot(p)]
}

// accessDataPathHasRoot reports whether a path's first step is the named attribute.
func accessDataPathHasRoot(p *tftypes.AttributePath, name string) bool {
	return accessDataPathRoot(p) == name
}

// accessDataPathRoot returns the path's first attribute name, or "" for the empty
// path or a path that does not start with one.
func accessDataPathRoot(p *tftypes.AttributePath) string {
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
