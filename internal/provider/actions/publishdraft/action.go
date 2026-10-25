// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package publishdraft is the pb_publish_draft action: it commits the tenant's
// whole draft configuration as the new active version.
package publishdraft

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/action"
	"github.com/hashicorp/terraform-plugin-framework/action/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

const (
	Label    = "Draft"
	Endpoint = "/v1/configuration-management/draft/publish"
)

var (
	_ action.Action              = (*Action)(nil)
	_ action.ActionWithConfigure = (*Action)(nil)

	// ErrEmptyDraft is the 409 CONFLICT the API returns when there is nothing to publish.
	ErrEmptyDraft = errors.New("the draft has no pending changes")
)

func NewAction() action.Action { return &Action{} }

type Action struct {
	client *client.Client
}

type Model struct {
	Description types.String `tfsdk:"description"`
}

type body struct {
	Description string `json:"description"`
}

func (a *Action) Metadata(_ context.Context, req action.MetadataRequest, resp *action.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_publish_draft"
}

func (a *Action) Schema(_ context.Context, _ action.SchemaRequest, resp *action.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Publishes the tenant's whole draft configuration as the new active version. " +
			"Every pb resource writes to the draft, so nothing reaches users until the draft is published. " +
			"Requires Terraform 1.14 or later.",
		Attributes: map[string]schema.Attribute{
			"description": schema.StringAttribute{
				MarkdownDescription: "Describes the published version in the configuration history.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthAtMost(255)},
			},
		},
	}
}

func (a *Action) Configure(_ context.Context, req action.ConfigureRequest, resp *action.ConfigureResponse) {
	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
	if !ok {
		return
	}
	a.client = c
}

func (a *Action) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	var config Model
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := Publish(ctx, a.client, config.Description)
	if errors.Is(err, ErrEmptyDraft) {
		resp.Diagnostics.AddWarning("Nothing to publish", "The draft has no pending changes, so no new version was created.")
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "publishing", Label, "", err)
		return
	}
	resp.SendProgress(action.InvokeProgressEvent{Message: "Draft published"})
}

// Publish is exported for the acceptance test's CheckDestroy.
func Publish(ctx context.Context, c *client.Client, description types.String) error {
	var req any
	if !description.IsNull() {
		req = body{Description: description.ValueString()}
	}
	raw, err := c.Do(ctx, "POST", Endpoint, req)
	if err == nil {
		return nil
	}
	var out struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &out) == nil && out.Error.Code == "CONFLICT" {
		return ErrEmptyDraft
	}
	return err
}
