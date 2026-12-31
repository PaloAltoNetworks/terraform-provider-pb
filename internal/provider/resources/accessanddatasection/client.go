// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

const (
	endpoint   = "/v1/policy/access-and-data/sections"
	policyPath = "/v1/policy/access-and-data"
	rulesPath  = "/v1/policy/access-and-data/rules"
	pageSize   = 200
	maxPages   = 100
)

type API struct{ http *client.Client }

// NewAPI is exported for the acceptance tests, which reach the API directly.
func NewAPI(c *client.Client) API { return API{http: c} }

// Create returns the new id; resource.go re-reads to build state.
func (a API) Create(ctx context.Context, body Body) (string, error) {
	raw, err := a.http.Do(ctx, "POST", endpoint, body)
	if err != nil {
		return "", err
	}
	var out client.IDResponse
	if err := client.Decode(raw, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}

func (a API) Read(ctx context.Context, id string) (Response, error) {
	var out Response
	raw, err := a.http.Do(ctx, "GET", endpoint+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, client.Decode(raw, &out)
}

// PATCH, not PUT: generator_config.yml points update at PATCH, so an omitted
// field keeps its current value.
func (a API) Update(ctx context.Context, id string, body Body) error {
	_, err := a.http.Do(ctx, "PATCH", endpoint+"/"+id, body)
	return err
}

func (a API) Delete(ctx context.Context, id string) error {
	_, err := a.http.Do(ctx, "DELETE", endpoint+"/"+id, nil)
	return err
}

// RulesInSection returns the section's rules in live order.
func (a API) RulesInSection(ctx context.Context, id string) ([]PolicyItem, error) {
	var out []PolicyItem
	cursor := ""

	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("policy returned more than %d pages; refusing to keep paging", maxPages)
		}

		q := url.Values{}
		q.Set("limit", strconv.Itoa(pageSize))
		if cursor != "" {
			q.Set("cursor", cursor)
		}

		raw, err := a.http.Do(ctx, "GET", policyPath+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var decoded listPage
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, fmt.Errorf("decoding policy page %d: %w", page, err)
		}
		for _, it := range decoded.Data {
			if it.Type == "Rule" && it.Section != nil && it.Section.Id == id {
				out = append(out, it)
			}
		}

		if !decoded.PageInfo.HasNextPage || decoded.PageInfo.Cursor == nil || *decoded.PageInfo.Cursor == "" {
			return out, nil
		}
		cursor = *decoded.PageInfo.Cursor
	}
}

// Rules listed here that sit elsewhere in the policy move into the section.
func (a API) PutPositions(ctx context.Context, id string, body PositionsBody) error {
	_, err := a.http.Do(ctx, "PUT", endpoint+"/"+id+"/positions", body)
	return err
}

func (a API) DeleteRule(ctx context.Context, id string) error {
	_, err := a.http.Do(ctx, "DELETE", rulesPath+"/"+id, nil)
	return err
}
