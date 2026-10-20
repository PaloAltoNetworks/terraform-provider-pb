// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_device_group"
)

// StateFromAPI folds a response into current, which is the plan on create and update and the prior state on read.
func StateFromAPI(ctx context.Context, api Response, current gen.DeviceGroupModel, diags *diag.Diagnostics) gen.DeviceGroupModel {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.Platform = types.StringValue(api.Platform)
	m.Attributes = attributesState(ctx, api.Attributes, current.Attributes, diags)

	return m
}

// GET always returns attributes, {} when no check is enabled, so that reads as null unless attributes was configured.
func attributesState(ctx context.Context, apiValue *Attributes, current gen.AttributesValue, diags *diag.Diagnostics) gen.AttributesValue {
	configured := !current.IsNull() && !current.IsUnknown()
	if apiValue == nil {
		apiValue = &Attributes{}
	}
	if !configured && *apiValue == (Attributes{}) {
		return gen.NewAttributesValueNull()
	}

	attrTypes := gen.AttributesValue{}.AttributeTypes(ctx)
	obj, d := types.ObjectValueFrom(ctx, attrTypes, apiValue)
	diags.Append(d...)
	if d.HasError() {
		return gen.NewAttributesValueNull()
	}

	checks := obj.Attributes()
	if configured {
		planned, d := current.ToObjectValue(ctx)
		diags.Append(d...)
		if d.HasError() {
			return gen.NewAttributesValueNull()
		}
		keepDisabledChecks(ctx, checks, planned.Attributes(), diags)
	}

	stateValue, d := gen.NewAttributesValue(attrTypes, checks)
	diags.Append(d...)
	return stateValue
}

// GET omits a check stored with enabled = false, so a configured disabled check is copied back from current.
func keepDisabledChecks(ctx context.Context, checks, planned map[string]attr.Value, diags *diag.Diagnostics) {
	for name, check := range planned {
		if checks[name].IsNull() && isDisabled(check) {
			checks[name] = unknownsToNull(ctx, check, diags)
		}
	}
}

// A field left out of a disabled check plans unknown because it is Computed; the server stores nothing for it.
func unknownsToNull(ctx context.Context, v attr.Value, diags *diag.Diagnostics) attr.Value {
	raw, err := v.ToTerraformValue(ctx)
	if err == nil {
		raw, err = tftypes.Transform(raw, func(_ *tftypes.AttributePath, x tftypes.Value) (tftypes.Value, error) {
			if !x.IsKnown() {
				return tftypes.NewValue(x.Type(), nil), nil
			}
			return x, nil
		})
	}
	if err == nil {
		var known attr.Value
		if known, err = v.Type(ctx).ValueFromTerraform(ctx, raw); err == nil {
			return known
		}
	}
	diags.AddError("Building a disabled check's state", err.Error())
	return v
}

func isDisabled(check attr.Value) bool {
	obj, ok := check.(basetypes.ObjectValue)
	if !ok {
		return false
	}
	enabled, ok := obj.Attributes()["enabled"].(basetypes.BoolValue)
	return ok && !enabled.IsNull() && !enabled.IsUnknown() && !enabled.ValueBool()
}
