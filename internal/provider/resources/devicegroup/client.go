// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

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
	endpoint = "/v1/device-groups"

	// The server caps limit at 1000; this only affects how many round trips a lookup costs.
	listPageSize = 1000

	// A repeating cursor would otherwise spin forever.
	maxListPages = 100
)

// API is the HTTP layer: four calls, each a request and a decode, and nothing
// else. Sequencing lives in resource.go; conversion in body.go and state.go.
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
	if out.Id == "" {
		return "", errors.New("the API created the device group but returned no id")
	}
	return out.Id, nil
}

// groupPath escapes the id, which can come from an import, and rejects an empty one, which would hit the collection.
func groupPath(id string) (string, error) {
	if id == "" {
		return "", errors.New("device group id is empty")
	}
	return endpoint + "/" + url.PathEscape(id), nil
}

func (a API) Read(ctx context.Context, id string) (Response, error) {
	var out Response
	path, err := groupPath(id)
	if err != nil {
		return out, err
	}
	raw, err := a.http.Do(ctx, "GET", path, nil)
	if err != nil {
		return out, err
	}
	return out, client.Decode(raw, &out)
}

// IDsByName returns the ids of the groups named exactly name, including case.
// The server's deviceGroup.name filter matches substrings, so "Eng" also
// returns "Engineering"; the exact comparison happens here.
func (a API) IDsByName(ctx context.Context, name string) ([]string, error) {
	var ids []string
	seen := map[string]bool{}
	cursor := ""

	for page := 0; ; page++ {
		if page >= maxListPages {
			return nil, fmt.Errorf("listing device groups named %q returned more than %d pages; refusing to keep paging", name, maxListPages)
		}

		q := url.Values{}
		q.Set("deviceGroup.name", name)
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
			return nil, fmt.Errorf("decoding device groups page %d: %w", page, err)
		}
		for _, g := range decoded.Data {
			if g.Name == name && !seen[g.Id] { // a shifting cursor window can repeat a group across pages
				seen[g.Id] = true
				ids = append(ids, g.Id)
			}
		}

		if !decoded.PageInfo.HasNextPage {
			return ids, nil
		}
		if decoded.PageInfo.Cursor == nil || *decoded.PageInfo.Cursor == "" {
			return nil, fmt.Errorf("device groups page %d has more groups but no cursor; refusing to return a partial list", page)
		}
		cursor = *decoded.PageInfo.Cursor
	}
}

func (a API) Update(ctx context.Context, id string, body Body) error {
	path, err := groupPath(id)
	if err != nil {
		return err
	}
	_, err = a.http.Do(ctx, "PUT", path, body)
	return err
}

func (a API) Delete(ctx context.Context, id string) error {
	path, err := groupPath(id)
	if err != nil {
		return err
	}
	_, err = a.http.Do(ctx, "DELETE", path, nil)
	return err
}
