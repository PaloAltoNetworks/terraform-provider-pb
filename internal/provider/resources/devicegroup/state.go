// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_device_group"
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

// DataSourceStateFromAPI builds the data source's state; there is no config to fold into, so the response is taken as it is.
func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) dsgen.DeviceGroupModel {
	m := dsgen.DeviceGroupModel{
		Id:         types.StringValue(api.Id),
		Name:       types.StringValue(api.Name),
		Platform:   types.StringValue(api.Platform),
		CreatedBy:  types.StringValue(api.CreatedBy),
		UpdatedBy:  types.StringValue(api.UpdatedBy),
		CreatedAt:  types.StringValue(api.CreatedAt),
		UpdatedAt:  types.StringValue(api.UpdatedAt),
		Attributes: dsgen.NewAttributesValueNull(),
	}

	devices, d := types.ListValueFrom(ctx, types.StringType, api.Devices)
	diags.Append(d...)
	m.Devices = devices

	if api.Attributes == nil {
		return m
	}
	attrTypes := dsgen.AttributesValue{}.AttributeTypes(ctx)
	obj, d := types.ObjectValueFrom(ctx, attrTypes, api.Attributes)
	diags.Append(d...)
	if d.HasError() {
		return m
	}
	m.Attributes, d = dsgen.NewAttributesValue(attrTypes, obj.Attributes())
	diags.Append(d...)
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
		checks = keepEmptyLists(ctx, obj, planned, diags).Attributes()
		keepDisabledChecks(checks, planned.Attributes())
	}

	stateValue, d := gen.NewAttributesValue(attrTypes, checks)
	diags.Append(d...)
	return stateValue
}

// The server never stores an empty list, so a list configured as [] reads back null; current's [] is kept where the response has none.
func keepEmptyLists(ctx context.Context, apiObj, current basetypes.ObjectValue, diags *diag.Diagnostics) basetypes.ObjectValue {
	apiRaw, err := apiObj.ToTerraformValue(ctx)
	var curRaw tftypes.Value
	if err == nil {
		curRaw, err = current.ToTerraformValue(ctx)
	}
	if err == nil {
		apiRaw, err = tftypes.Transform(apiRaw, func(p *tftypes.AttributePath, x tftypes.Value) (tftypes.Value, error) {
			if !x.IsNull() || !x.Type().Is(tftypes.List{}) {
				return x, nil
			}
			if at, rest, walkErr := tftypes.WalkAttributePath(curRaw, p); walkErr == nil && len(rest.Steps()) == 0 {
				if cur, ok := at.(tftypes.Value); ok && cur.IsKnown() && !cur.IsNull() && cur.Type().Equal(x.Type()) {
					var items []tftypes.Value
					if cur.As(&items) == nil && len(items) == 0 {
						return cur, nil
					}
				}
			}
			return x, nil
		})
	}
	if err == nil {
		var v attr.Value
		if v, err = apiObj.Type(ctx).ValueFromTerraform(ctx, apiRaw); err == nil {
			if obj, ok := v.(basetypes.ObjectValue); ok {
				return obj
			}
			err = fmt.Errorf("got %T, want an object", v)
		}
	}
	diags.AddError("Keeping configured empty lists", err.Error())
	return apiObj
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
