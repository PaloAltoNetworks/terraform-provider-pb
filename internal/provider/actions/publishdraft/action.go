// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package publishdraft is the prismabrowser_publish_draft action: it commits the tenant's
// draft configuration as the new active version, either whole or only the
// changes last updated by the caller.
package publishdraft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/action"
	"github.com/hashicorp/terraform-plugin-framework/action/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
)

const (
	Endpoint               = "/v1/configuration-management/draft/publish"
	PartialEndpoint        = "/v1/configuration-management/draft/partial-publish"
	PendingChangesEndpoint = "/v1/configuration-management/draft/pending-changes"

	previewHeader  = "x-prisma-browser-preview"
	previewFeature = "partial-publish"

	maxEntities = 1000
	maxPages    = 5
)

var (
	_ action.Action              = (*Action)(nil)
	_ action.ActionWithConfigure = (*Action)(nil)

	// ErrEmptyDraft is the 409 CONFLICT the API returns when there is nothing to publish.
	ErrEmptyDraft = errors.New("the draft has no pending changes")

	// ErrNothingOfMine means the caller has no pending change to publish.
	ErrNothingOfMine = errors.New("no pending change was last updated by this provider's identity")

	// ErrTooManyOfMine means the caller's changes do not fit one partial publish.
	ErrTooManyOfMine = fmt.Errorf("more than %d pending changes were last updated by this provider's identity", maxEntities)

	// ErrChangedSinceListed is the 409 ENTITY_CHANGED the API returns when a listed change was edited again.
	ErrChangedSinceListed = errors.New("a pending change was edited after it was listed")
)

func NewAction() action.Action { return &Action{} }

type Action struct {
	client *client.Client
}

type Model struct {
	Description   types.String `tfsdk:"description"`
	OnlyMyChanges types.Bool   `tfsdk:"only_my_changes"`
}

type body struct {
	Description string `json:"description"`
}

type pendingChange struct {
	EntityID   string `json:"entityId"`
	UpdateTime string `json:"updateTime"`
}

type pendingChangesPage struct {
	PageInfo struct {
		HasNextPage bool    `json:"hasNextPage"`
		Cursor      *string `json:"cursor"`
	} `json:"pageInfo"`
	Data []pendingChange `json:"data"`
}

type partialBody struct {
	Description string          `json:"description,omitempty"`
	Entities    []pendingChange `json:"entities"`
}

func (a *Action) Metadata(_ context.Context, req action.MetadataRequest, resp *action.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_publish_draft"
}

func (a *Action) Schema(_ context.Context, _ action.SchemaRequest, resp *action.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Publishes the tenant's draft configuration as the new active version. " +
			"By default it publishes the whole draft. " +
			"Every pb resource writes to the draft, so nothing reaches users until the draft is published. " +
			"Requires Terraform 1.14 or later.",
		Attributes: map[string]schema.Attribute{
			"description": schema.StringAttribute{
				MarkdownDescription: "Describes the published version in the configuration history.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.UTF8LengthBetween(1, 255)},
			},
			"only_my_changes": schema.BoolAttribute{
				MarkdownDescription: "When true, publishes only the pending changes last updated by the identity this provider authenticates as (its service account), and leaves everyone else's changes in the draft. " +
					"The changes are listed first and then published with the update time each had when listed, so the publish fails if one of them is edited in between. " +
					"Fails if there are more than 1000 such changes. " +
					"Needs partial publish to be enabled for the tenant.",
				Optional: true,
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

	if config.OnlyMyChanges.ValueBool() {
		a.invokeOnlyMine(ctx, config, resp)
		return
	}

	err := Publish(ctx, a.client, config.Description)
	if errors.Is(err, ErrEmptyDraft) {
		resp.Diagnostics.AddWarning("Nothing to publish", "The draft has no pending changes, so no new version was created.")
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "publishing", "Draft", "", err)
		return
	}
	resp.SendProgress(action.InvokeProgressEvent{Message: "Draft published"})
}

func (a *Action) invokeOnlyMine(ctx context.Context, config Model, resp *action.InvokeResponse) {
	published, err := PublishMine(ctx, a.client, config.Description)
	if errors.Is(err, ErrNothingOfMine) {
		resp.Diagnostics.AddWarning("Nothing to publish", "No pending change was last updated by this provider's identity, so no new version was created.")
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "publishing", "Draft changes made by this provider", "", err)
		return
	}
	noun := "changes"
	if published == 1 {
		noun = "change"
	}
	resp.SendProgress(action.InvokeProgressEvent{Message: fmt.Sprintf("Published %d %s made by this provider", published, noun)})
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

// PublishMine publishes only the pending changes last updated by the caller and returns how many.
func PublishMine(ctx context.Context, c *client.Client, description types.String) (int, error) {
	changes, err := listMine(ctx, c)
	if err != nil {
		return 0, err
	}
	if len(changes) == 0 {
		return 0, ErrNothingOfMine
	}

	req := partialBody{Entities: changes}
	if !description.IsNull() {
		req.Description = description.ValueString()
	}

	raw, err := c.Do(ctx, "POST", PartialEndpoint, req, client.Header{Key: previewHeader, Value: previewFeature})
	if err == nil {
		return len(changes), nil
	}
	var out struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &out) == nil && out.Error.Code == "ENTITY_CHANGED" {
		return 0, fmt.Errorf("%w, run the action again: %w", ErrChangedSinceListed, err)
	}
	if errors.Is(err, client.ErrNotFound) {
		return 0, fmt.Errorf("%w: POST %s -> 404: %s", err, PartialEndpoint, raw)
	}
	return 0, err
}

// listMine returns the pending changes last updated by the caller. It stops
// as soon as there are more than one partial publish accepts.
func listMine(ctx context.Context, c *client.Client) ([]pendingChange, error) {
	var out []pendingChange
	cursor := ""

	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("pending changes returned more than %d pages; refusing to keep paging", maxPages)
		}

		q := url.Values{}
		q.Set("lastUpdatedBy", "me")
		q.Set("limit", strconv.Itoa(maxEntities))
		if cursor != "" {
			q.Set("cursor", cursor)
		}

		raw, err := c.Do(ctx, "GET", PendingChangesEndpoint+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var decoded pendingChangesPage
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, fmt.Errorf("decoding pending changes page %d: %w", page, err)
		}
		for _, ch := range decoded.Data {
			if ch.EntityID == "" || ch.UpdateTime == "" {
				return nil, fmt.Errorf("a pending change came back without its entityId or updateTime (entityId %q); refusing to publish without the update time that guards against edits in between", ch.EntityID)
			}
		}
		out = append(out, decoded.Data...)
		if len(out) > maxEntities {
			return nil, ErrTooManyOfMine
		}

		if !decoded.PageInfo.HasNextPage || decoded.PageInfo.Cursor == nil || *decoded.PageInfo.Cursor == "" {
			return out, nil
		}
		cursor = *decoded.PageInfo.Cursor
	}
}
