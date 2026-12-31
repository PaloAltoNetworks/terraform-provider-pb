// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_device_group"
)

// BodyFromPlan builds the POST and PUT payload; PUT replaces the whole group, so leaving attributes out disables every check.
func BodyFromPlan(ctx context.Context, plan gen.DeviceGroupModel, diags *diag.Diagnostics) Body {
	return Body{
		Name:       plan.Name.ValueString(),
		Platform:   plan.Platform.ValueString(),
		Attributes: attributesBody(ctx, plan.Attributes, diags),
	}
}

func attributesBody(ctx context.Context, plan gen.AttributesValue, diags *diag.Diagnostics) *Attributes {
	if plan.IsNull() || plan.IsUnknown() {
		return nil
	}
	obj, d := plan.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return nil
	}
	var body Attributes
	diags.Append(obj.As(ctx, &body, basetypes.ObjectAsOptions{UnhandledUnknownAsEmpty: true})...)
	return &body
}
