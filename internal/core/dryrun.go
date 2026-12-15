// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Planning from a server's dry run, without knowing any field. A resource sends its configuration
// to the dry run, converts the resolved result into its model, and hands the raw value to
// MergeResolved, which builds the plan from it by path alone. The dry run plans; it never decides
// state, which is the GET.

// ResolvedRaw converts a model into the raw value of the schema s carries.
func ResolvedRaw(ctx context.Context, s tfsdk.Plan, model any) (tftypes.Value, diag.Diagnostics) {
	holder := tfsdk.Plan{Schema: s.Schema, Raw: s.Raw}
	diags := holder.Set(ctx, model)
	return holder.Raw, diags
}

// MarkUnknown sets the value at path to unknown, as a create plans its id.
func MarkUnknown(raw tftypes.Value, path *tftypes.AttributePath) (tftypes.Value, error) {
	return tftypes.Transform(raw, func(at *tftypes.AttributePath, value tftypes.Value) (tftypes.Value, error) {
		if at.Equal(path) {
			return tftypes.NewValue(value.Type(), tftypes.UnknownValue), nil
		}
		return value, nil
	})
}

// MergeResolved writes the server-resolved values into the plan.
//
// A Computed attribute the configuration leaves null takes the resolved value. One whose parent
// resolved to nothing is planned null, so a configured object the server does not store plans with
// null children. A configured value is never touched, because Terraform requires the plan to equal
// it.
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
