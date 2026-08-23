// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_device_group"
)

// deviceGroupBody is the POST/PUT payload. Both take DeviceGroupRequest, which
// carries no devices: membership is managed by PATCH (serialsToAdd /
// serialsToRemove) or by the device itself matching the attributes, never by
// this resource.
type deviceGroupBody struct {
	Attributes *deviceGroupAttributesBody `json:"attributes,omitempty"`
	Name       string                     `json:"name"`
	Platform   string                     `json:"platform"`
}

// deviceGroupAPIResponse is the GET body.
type deviceGroupAPIResponse struct {
	Attributes *deviceGroupAttributesBody `json:"attributes"`
	Devices    []string                   `json:"devices"`
	Id         string                     `json:"id"`
	Name       string                     `json:"name"`
	Platform   string                     `json:"platform"`
}

func deviceGroupBodyFromPlan(ctx context.Context, plan gen.DeviceGroupModel, diags *diag.Diagnostics) deviceGroupBody {
	return deviceGroupBody{
		Attributes: deviceGroupAttributesToBody(ctx, plan.Attributes, diags),
		Name:       plan.Name.ValueString(),
		Platform:   plan.Platform.ValueString(),
	}
}

func deviceGroupStateFromAPI(ctx context.Context, api deviceGroupAPIResponse, diags *diag.Diagnostics) gen.DeviceGroupModel {
	return gen.DeviceGroupModel{
		Attributes: deviceGroupAttributesToState(ctx, api.Attributes, diags),
		Devices:    stringsToState(api.Devices, diags),
		Id:         types.StringValue(api.Id),
		Name:       types.StringValue(api.Name),
		Platform:   types.StringValue(api.Platform),
	}
}
