// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package user

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

const (
	endpoint = "/v1/users"

	// The server caps limit at 1000; this only affects how many round trips a lookup costs.
	listPageSize = 1000

	// A repeating cursor would otherwise spin forever.
	maxListPages = 100
)

// API is the HTTP layer: one call per endpoint operation, each a request and a decode, and nothing else.
type API struct{ http *client.Client }

// NewAPI is exported for the acceptance tests, which reach the API directly.
func NewAPI(c *client.Client) API { return API{http: c} }

// Read returns one user. Unlike the list, it also returns deleted users.
func (a API) Read(ctx context.Context, id string) (Response, error) {
	var out Response
	if id == "" {
		return out, errors.New("user id is empty")
	}
	raw, err := a.http.Do(ctx, "GET", endpoint+"/"+url.PathEscape(id), nil)
	if err != nil {
		return out, err
	}
	return out, client.Decode(raw, &out)
}

// UsersByEmail returns the users whose email is exactly email,
// including case: the server's user.email filter is an exact match. Emails are
// not unique: users from different identity providers can share one. Deleted
// users are not listed.
func (a API) UsersByEmail(ctx context.Context, email string) ([]Response, error) {
	var users []Response
	seen := map[string]bool{}
	cursor := ""

	for page := 0; ; page++ {
		if page >= maxListPages {
			return nil, fmt.Errorf("listing users with email %q returned more than %d pages; refusing to keep paging", email, maxListPages)
		}

		q := url.Values{}
		q.Set("user.email", email)
		q.Set("limit", strconv.Itoa(listPageSize))
		q.Set("includeTotalCount", "false")
		if cursor != "" {
			q.Set("cursor", cursor)
		}

		raw, err := a.http.Do(ctx, "GET", endpoint+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var decoded listPage
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, fmt.Errorf("decoding users page %d: %w", page, err)
		}
		for _, u := range decoded.Data {
			if !seen[u.Id] { // a shifting cursor window can repeat a user across pages
				seen[u.Id] = true
				users = append(users, u)
			}
		}

		if !decoded.PageInfo.HasNextPage {
			return users, nil
		}
		if decoded.PageInfo.Cursor == nil || *decoded.PageInfo.Cursor == "" {
			return nil, fmt.Errorf("users page %d has more users but no cursor; refusing to return a partial list", page)
		}
		cursor = *decoded.PageInfo.Cursor
	}
}
