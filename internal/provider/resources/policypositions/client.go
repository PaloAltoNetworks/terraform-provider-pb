// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// The HTTP layer: two calls, each a request and a decode. Sequencing is in
// resource.go, ordering logic is in moves.go.
//
// This is not the usual four-call shape the other resources implement. There is
// no POST and no DELETE here because nothing is created or destroyed — the
// resource repositions rules that already exist.

const (
	// pageSize is what GET /v1/policy/{type} is asked for per page. The endpoint
	// paginates, so the size only affects how many round trips a large policy
	// costs.
	pageSize = 200

	// maxPages bounds the pagination loop. A server that kept returning
	// hasNextPage with the same cursor would otherwise spin forever; failing
	// with a clear message beats hanging a plan.
	maxPages = 100
)

type API struct{ http *client.Client }

// NewAPI builds the client. Exported for the acceptance tests, which reach the
// API without going through Terraform to introduce drift.
func NewAPI(c *client.Client) API { return API{http: c} }

func policyPath(policyType string) string { return "/v1/policy/" + policyType }

// ListOrder returns the live policy in position order, following pagination to
// the end. The whole list is needed: a move is expressed relative to a sibling,
// so a partial view could anchor against the wrong one.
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
		// json.Unmarshal, not client.Decode. Decode unwraps the {data: ...}
		// envelope, and for this endpoint the envelope is the point: pageInfo
		// sits beside data and carries the cursor. Unwrapping loses it and the
		// loop would stop after one page.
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

// Move applies an ordered batch of moves and returns how many items the server
// reports repositioning. The API applies them atomically: if one fails none are
// applied, so a partial reorder is not a state this resource has to recover
// from.
//
// The returned count is for logging only. It describes what this call did, not
// what the policy looks like, and no endpoint can report it again afterwards —
// so it must not reach state.
func (a API) Move(ctx context.Context, policyType string, body Body) (int64, error) {
	raw, err := a.http.Do(ctx, "PATCH", policyPath(policyType)+"/positions", body)
	if err != nil {
		return 0, err
	}
	var out Response
	if err := client.Decode(raw, &out); err != nil {
		return 0, err
	}
	return out.ItemsUpdated, nil
}
