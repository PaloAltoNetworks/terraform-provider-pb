// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

const (
	// Only affects how many round trips a large policy costs.
	pageSize = 200

	// A repeating cursor would otherwise spin forever.
	maxPages = 100
)

type API struct{ http *client.Client }

// Exported for the acceptance tests, which reach the API directly.
func NewAPI(c *client.Client) API { return API{http: c} }

func policyPath(policyType string) string { return "/v1/policy/" + policyType }

// The whole list is needed: PUT positions rejects a body that leaves anything out.
func (a API) ListOrder(ctx context.Context, policyType string) ([]PolicyItem, error) {
	var out []PolicyItem
	cursor := ""

	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("policy %s returned more than %d pages; refusing to keep paging", policyType, maxPages)
		}

		q := url.Values{}
		q.Set("limit", strconv.Itoa(pageSize))
		if cursor != "" {
			q.Set("cursor", cursor)
		}

		raw, err := a.http.Do(ctx, "GET", policyPath(policyType)+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		// Not client.Decode: it unwraps the {data: ...} envelope, and pageInfo
		// sits beside data.
		var decoded listPage
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, fmt.Errorf("decoding policy %s page %d: %w", policyType, page, err)
		}
		out = append(out, decoded.Data...)

		if !decoded.PageInfo.HasNextPage || decoded.PageInfo.Cursor == nil || *decoded.PageInfo.Cursor == "" {
			return out, nil
		}
		cursor = *decoded.PageInfo.Cursor
	}
}

func (a API) Put(ctx context.Context, policyType string, body Body) error {
	_, err := a.http.Do(ctx, "PUT", policyPath(policyType)+"/positions", body)
	return err
}

func (a API) DeleteRule(ctx context.Context, policyType, id string) error {
	_, err := a.http.Do(ctx, "DELETE", policyPath(policyType)+"/rules/"+id, nil)
	return err
}

// Without deleteRules the API moves the section's rules to the top level, so a listed rule survives.
func (a API) DeleteSection(ctx context.Context, policyType, id string) error {
	_, err := a.http.Do(ctx, "DELETE", policyPath(policyType)+"/sections/"+id, nil)
	return err
}
