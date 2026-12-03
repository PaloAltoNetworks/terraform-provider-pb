// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package catalogapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

const (
	endpoint = "/v1/applications/type/catalog"

	// Only affects how many round trips a name search costs.
	pageSize = 100

	// A repeating cursor would otherwise spin forever.
	maxPages = 100
)

// API is the HTTP layer: one call per endpoint operation, each a request and a
// decode, and nothing else.
type API struct{ http *client.Client }

// Read returns the application with this id. One that does not exist returns ErrNotFound.
func (a API) Read(ctx context.Context, id string) (Application, error) {
	var out Application
	if id == "" {
		return out, errors.New("catalog application id is empty")
	}
	// Unlike the listing, this endpoint rejects includeCatalogAttributes and always returns them.
	raw, err := a.http.Do(ctx, "GET", endpoint+"/"+url.PathEscape(id), nil)
	if err != nil {
		return out, err
	}
	err = client.Decode(raw, &out)
	return out, err
}

// Search returns every application the server's name search returns, across all pages.
// The caller decides which of them it wants: the API's match is not necessarily exact.
func (a API) Search(ctx context.Context, name string) ([]Application, error) {
	var found []Application
	cursor := ""

	for n := 0; ; n++ {
		if n >= maxPages {
			return nil, fmt.Errorf("searching catalog applications for %q returned more than %d pages; refusing to keep paging", name, maxPages)
		}

		q := url.Values{}
		q.Set("name", name)
		q.Set("includeCatalogAttributes", "true")
		q.Set("includeTotalCount", "false")
		q.Set("limit", strconv.Itoa(pageSize))
		if cursor != "" {
			q.Set("cursor", cursor)
		}

		raw, err := a.http.Do(ctx, "GET", endpoint+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		var decoded page
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, fmt.Errorf("decoding page %d of the catalog search for %q: %w", n, name, err)
		}
		found = append(found, decoded.Data...)

		if !decoded.PageInfo.HasNextPage {
			return found, nil
		}
		if decoded.PageInfo.Cursor == "" {
			return nil, fmt.Errorf("page %d of the catalog search for %q has more results but no cursor; refusing to return a partial list", n, name)
		}
		cursor = decoded.PageInfo.Cursor
	}
}
