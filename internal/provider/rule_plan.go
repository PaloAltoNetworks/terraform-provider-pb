// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Plan pinning, shared by the four rule resources and the four section resources.
//
// The GET for these resources omits fields rather than returning them null: which
// tracking fields come back depends on logLevel, and the same holds in the other
// control trees. An omitted field lands in state as null.
//
// Once anything about the resource changes, the framework marks every Computed
// attribute with a null configuration as unknown, so the provider has the chance
// to fill it in (server_planresourcechange.go, MarkComputedNilsAsUnknown). Nothing
// ever does, so the plan never settles: measured on a minimal access-and-data
// rule, 19 such attributes mark the resource as updating, which in turn
// invalidates 13 computed attributes that do hold values.
//
// Note the framework only does this when the proposed plan already differs from
// prior state, so a resource nobody touched stays quiet. The cascade needs one
// real change to start it.
//
// UseStateForUnknown is the usual fix, but as an attribute-level modifier it
// panics on these generated nested object types (ValueFromObject is strict about
// the concrete type it receives). Doing the same job once, at resource level, on
// the raw tftypes value sidesteps that.
//
// Cost of this approach: removing an attribute from configuration inside a pinned
// subtree plans as unknown and is pinned back to its prior value, so the removal
// does not take effect. That is the same trade UseStateForUnknown makes everywhere
// else, and it is preferable to a resource that can never reach a clean plan.
//
// The individual controls no longer pay that cost, because they are plain Optional
// rather than Optional+Computed (optionalize_controls.py) and so never go unknown.
//
// data_controls and login_controls are still pinned even so, and the reason is a
// level down. optionalize_controls stops at the control itself; the fields inside a
// configured control stay Optional+Computed, because some of them the server really
// does fill in. Dropping the two entries was tried and the plan came back with
// data_controls.clipboard.data_in.custom_dialog_text, exclude_elements,
// exclude_omnibox and user_prompt all "known after apply". The container and the
// controls are settled; their children are not.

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
	pinned map[string]bool,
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
			return pinned[root] || (root == positioningAttr && pinPositioning)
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

// The subtrees pinned per resource. positioning and priority are handled by
// pinUnknownsToPriorState itself and are deliberately absent here.
//
// section, policy_profile and control_set are server-assigned but only ever change
// when the entity moves, which is itself a known config change. They are pinned
// because the API returns them null for an entity in no section, and a null that
// arrives as "absent" would otherwise keep the plan unsettled forever.
//
// The Required containers — controls, access, applications, tracking — are listed
// even though a Required attribute is never null in configuration: their nested
// children are Optional+Computed and do go unknown, and pinning happens at the
// highest unknown node inside the subtree.

var accessDataPinnedSubtrees = map[string]bool{
	"access":               true,
	"applications":         true,
	"tracking":             true,
	"data_controls":        true,
	"login_controls":       true,
	"scope":                true,
	"authentication_state": true,
	"section":              true,
	"control_set":          true,
}

// The other three rule families pin nothing beyond positioning and priority.
//
// Not because they cannot: with the controls now plain Optional there is no
// unknown left inside a control tree for a pin to replace, so pinning them is
// harmless. Verified by switching securityRulePinnedSubtrees to the full set and
// running TestAccSecurityRule_controls, which removes a control in its last step
// and asserts it goes null -- it passes. Under Optional+Computed that same
// combination failed with "web_usb_api: expected null, got map", because the
// removal depended on the framework's unknown surviving as far as ToBody.
//
// They pin nothing because they need nothing: these families reach a clean plan
// without it, and every acceptance step asserts an empty plan. Machinery with no
// demonstrated need is machinery to explain later.
var securityRulePinnedSubtrees = map[string]bool{}

var customizationRulePinnedSubtrees = map[string]bool{}

var signInRulePinnedSubtrees = map[string]bool{}

// A section carries no control tree; positioning and priority are the whole job.
var sectionPinnedSubtrees = map[string]bool{}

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
	pinUnknownsToPriorState(req, resp, "Access and Data Rule", accessDataPinnedSubtrees)
}

func (r *securityRuleResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Security Rule", securityRulePinnedSubtrees)
}

func (r *customizationRuleResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Customization Rule", customizationRulePinnedSubtrees)
}

func (r *signInRuleResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Sign-In Rule", signInRulePinnedSubtrees)
}

func (r *securitySectionResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Security Section", sectionPinnedSubtrees)
}

func (r *signInSectionResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Sign-In Section", sectionPinnedSubtrees)
}

func (r *customizationSectionResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Customization Section", sectionPinnedSubtrees)
}

func (r *accessAndDataSectionResource) ModifyPlan(_ context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	pinUnknownsToPriorState(req, resp, "Access and Data Section", sectionPinnedSubtrees)
}
