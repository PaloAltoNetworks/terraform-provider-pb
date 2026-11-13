// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Planning from a server's dry run, without knowing any field. A resource sends its configuration
// to the dry run, converts the resolved result into its model, and hands the raw values here:
//   - MergeResolved builds the plan from the resolved value.
//   - Reconcile builds state after a write, or on refresh, from what the server read back.
//
// Both work by path alone. The rule they share: a value the configuration sets is the
// practitioner's, and it stays as written whenever the server confirms it stores exactly what the
// dry run predicted for it, even when that is nothing (a default the server omits) or a rewritten
// form of it.

// ResolvedRaw converts a model into the raw value of the schema s carries.
func ResolvedRaw(ctx context.Context, s tfsdk.Plan, model any) (tftypes.Value, diag.Diagnostics) {
	holder := tfsdk.Plan{Schema: s.Schema, Raw: s.Raw}
	diags := holder.Set(ctx, model)
	return holder.Raw, diags
}

// MergeResolved writes the server-resolved values into the plan.
//
// A Computed attribute the configuration leaves null takes the resolved value. One whose parent
// resolved to nothing is planned null, so a configured object the server does not store plans with
// null children. A configured value is never touched, because Terraform requires the plan to equal
// it; Reconcile keeps it in state after the apply.
func MergeResolved(ctx context.Context, config tfsdk.Config, plan *tfsdk.Plan, resolved tftypes.Value, diags *diag.Diagnostics) {
	merged, err := tftypes.Transform(plan.Raw, func(path *tftypes.AttributePath, planned tftypes.Value) (tftypes.Value, error) {
		if len(path.Steps()) == 0 {
			return planned, nil
		}

		configured, ok := valueAt(config.Raw, path)
		if !ok || !configured.IsNull() {
			return planned, nil
		}

		if !isComputedAt(ctx, plan, path) {
			return planned, nil
		}

		resolvedHere, ok := valueOrNullAt(resolved, path, planned.Type())
		if !ok || !resolvedHere.IsFullyKnown() || !resolvedHere.Type().Equal(planned.Type()) {
			return planned, nil
		}
		return resolvedHere, nil
	})
	if err != nil {
		diags.AddError("Could not apply the dry-run result to the plan", err.Error())
		return
	}
	plan.Raw = merged
}

// Propose is what Terraform proposes as the plan of a resource, for a value held where Terraform makes no
// proposal of its own, such as a rule written inside a list: the configuration, with each Computed
// attribute the configuration leaves null taking its prior value, or unknown when there is no prior
// (the value is new). The framework does this for every resource, before ModifyPlan.
//
// prior is the zero tftypes.Value when there is none.
func Propose(ctx context.Context, s schema.Schema, config, prior tftypes.Value) (tftypes.Value, error) {
	holder := tfsdk.Plan{Schema: s}
	hasPrior := prior.Type() != nil && !prior.IsNull()
	return tftypes.Transform(config, func(path *tftypes.AttributePath, configured tftypes.Value) (tftypes.Value, error) {
		if len(path.Steps()) == 0 || !configured.IsNull() || !isComputedAt(ctx, &holder, path) {
			return configured, nil
		}
		if hasPrior {
			if priorHere, ok := valueAt(prior, path); ok && priorHere.Type().Equal(configured.Type()) {
				return priorHere, nil
			}
		}
		return tftypes.NewValue(configured.Type(), tftypes.UnknownValue), nil
	})
}

// Reconcile decides state from what the server read back.
//
// State is read, except at a path where read differs from planned but equals resolved: the server
// stored exactly what it promised for the planned value, so the planned value stays. That is how a
// configured default the server omits, or a value it rewrites, survives. Anywhere read differs from
// both, read wins, which is a real change: drift on refresh, or an inconsistency after an apply that
// Terraform then reports.
//
// After a write, planned is the plan and resolved is the write's response. On refresh, planned is
// the prior state and resolved is a dry run of the prior state.
func Reconcile(planned, resolved, read tftypes.Value) (tftypes.Value, error) {
	return tftypes.Transform(read, func(path *tftypes.AttributePath, current tftypes.Value) (tftypes.Value, error) {
		if len(path.Steps()) == 0 {
			return current, nil
		}

		plannedHere, ok := valueAt(planned, path)
		if !ok || !plannedHere.IsFullyKnown() || !plannedHere.Type().Equal(current.Type()) {
			return current, nil
		}
		if current.Equal(plannedHere) {
			return current, nil
		}

		readHere, ok := valueAt(read, path)
		if !ok {
			return current, nil
		}
		resolvedHere, ok := valueOrNullAt(resolved, path, current.Type())
		if !ok || !readHere.Equal(resolvedHere) {
			return current, nil
		}
		return plannedHere, nil
	})
}

// isComputedAt reports whether the plan's schema declares the attribute at path as Computed. A path the
// schema does not describe is not Computed.
func isComputedAt(ctx context.Context, plan *tfsdk.Plan, path *tftypes.AttributePath) bool {
	attr, err := plan.Schema.AttributeAtTerraformPath(ctx, path)
	return err == nil && attr.IsComputed()
}

// valueAt reads the value at path, reporting false when the path cannot be followed.
func valueAt(root tftypes.Value, path *tftypes.AttributePath) (tftypes.Value, bool) {
	got, _, err := tftypes.WalkAttributePath(root, path)
	if err != nil {
		return tftypes.Value{}, false
	}
	value, ok := got.(tftypes.Value)
	return value, ok
}

// valueOrNullAt reads the value at path. When the path stops at a null ancestor, the value is null
// of typ: the server resolved the whole parent to nothing.
func valueOrNullAt(root tftypes.Value, path *tftypes.AttributePath, typ tftypes.Type) (tftypes.Value, bool) {
	if value, ok := valueAt(root, path); ok {
		return value, true
	}
	steps := path.Steps()
	for n := len(steps) - 1; n > 0; n-- {
		ancestor, ok := valueAt(root, tftypes.NewAttributePathWithSteps(steps[:n]))
		if !ok {
			continue
		}
		if ancestor.IsKnown() && ancestor.IsNull() {
			return tftypes.NewValue(typ, nil), true
		}
		return tftypes.Value{}, false
	}
	return tftypes.Value{}, false
}
