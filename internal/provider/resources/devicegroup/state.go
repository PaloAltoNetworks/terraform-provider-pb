// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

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
		keepDisabledChecks(checks, planned.Attributes())
	}

	stateValue, d := gen.NewAttributesValue(attrTypes, checks)
	diags.Append(d...)
	return stateValue
}

// GET omits a check stored with enabled = false, so a configured disabled check is copied back from current.
func keepDisabledChecks(checks, planned map[string]attr.Value) {
	for name, check := range planned {
		if checks[name].IsNull() && isDisabled(check) {
			checks[name] = check
		}
	}
}

func isDisabled(check attr.Value) bool {
	obj, ok := check.(basetypes.ObjectValue)
	if !ok {
		return false
	}
	enabled, ok := obj.Attributes()["enabled"].(basetypes.BoolValue)
	return ok && !enabled.IsNull() && !enabled.IsUnknown() && !enabled.ValueBool()
}
