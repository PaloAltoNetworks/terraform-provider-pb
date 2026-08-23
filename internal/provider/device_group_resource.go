// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_device_group"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

var (
	_ resource.Resource                = &deviceGroupResource{}
	_ resource.ResourceWithConfigure   = &deviceGroupResource{}
	_ resource.ResourceWithImportState = &deviceGroupResource{}
)

func NewDeviceGroupResource() resource.Resource {
	return &deviceGroupResource{}
}

type deviceGroupResource struct {
	client deviceGroupClient
}

func (r *deviceGroupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_device_group"
}

func (r *deviceGroupResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	s := gen.DeviceGroupResourceSchema(ctx)

	// id is server-assigned and stable. devices is server-owned membership: the
	// write payload cannot carry it, so without this it would go unknown on every
	// update and show a spurious diff.
	shared.AttachUseStateForUnknown(&s, "id")
	shared.AttachUseStateForUnknown(&s, "devices")

	resp.Schema = s
}

func (r *deviceGroupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return // provider not yet configured
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T.", req.ProviderData),
		)
		return
	}
	r.client = deviceGroupClient{http: c}
}

func (r *deviceGroupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan gen.DeviceGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := deviceGroupBodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id, err := r.client.CreateDeviceGroup(ctx, body)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error creating Device Group",
			fmt.Sprintf("creating Device Group (%s): %s", plan.Name.ValueString(), err),
		)
		return
	}

	// The create response carries only {id}; re-read for the full object.
	api, err := r.client.GetDeviceGroup(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Device Group after create",
			fmt.Sprintf("reading Device Group (%s): %s", id, err),
		)
		return
	}

	state := deviceGroupStateFromAPI(ctx, api, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *deviceGroupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data gen.DeviceGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	api, err := r.client.GetDeviceGroup(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		tflog.Warn(ctx, "Device Group not found, removing from state", map[string]any{"id": id})
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Device Group",
			fmt.Sprintf("reading Device Group (%s): %s", id, err),
		)
		return
	}

	state := deviceGroupStateFromAPI(ctx, api, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *deviceGroupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state gen.DeviceGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	body := deviceGroupBodyFromPlan(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.Id.ValueString()
	if err := r.client.UpdateDeviceGroup(ctx, id, body); err != nil {
		resp.Diagnostics.AddError(
			"Error updating Device Group",
			fmt.Sprintf("updating Device Group (%s): %s", id, err),
		)
		return
	}

	api, err := r.client.GetDeviceGroup(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Device Group after update",
			fmt.Sprintf("reading Device Group (%s): %s", id, err),
		)
		return
	}

	newState := deviceGroupStateFromAPI(ctx, api, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &newState)...)
}

func (r *deviceGroupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data gen.DeviceGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.Id.ValueString()
	err := r.client.DeleteDeviceGroup(ctx, id)
	if errors.Is(err, client.ErrNotFound) {
		return // already gone: desired end state reached
	}
	if err != nil {
		resp.Diagnostics.AddError(
			"Error deleting Device Group",
			fmt.Sprintf("deleting Device Group (%s): %s", id, err),
		)
	}
}

func (r *deviceGroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
