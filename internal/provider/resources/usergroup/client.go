// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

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
	endpoint = "/v1/user-groups"

	// Members of a group are served by a preview operation. Without this header
	// the API answers 400, and GET /v1/users?groupId= is no substitute: it reads
	// the active configuration, so a group that only exists in the draft shows
	// no members.
	membersSuffix  = "/members"
	previewHeader  = "x-prisma-browser-preview"
	previewFeature = "user-group-members"

	// Only affects how many round trips a large group costs.
	pageSize = 1000

	// A repeating cursor would otherwise spin forever.
	maxPages = 100
)

// API is the HTTP layer: one call per endpoint operation, each a request and a
// decode, and nothing else. Sequencing lives in resource.go; conversion in
// body.go and state.go.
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
		return "", errors.New("the API created the user group but returned no id")
	}
	return out.Id, nil
}

// groupPath escapes the id, which can come from an import, and rejects an empty
// one, which would hit the list endpoint.
func groupPath(id string) (string, error) {
	if id == "" {
		return "", errors.New("user group id is empty")
	}
	return endpoint + "/" + url.PathEscape(id), nil
}

// GetGroup returns the group without its members, for callers that do not need
// them. A group that does not exist returns ErrNotFound.
func (a API) GetGroup(ctx context.Context, id string) (Response, error) {
	var out Response
	path, err := groupPath(id)
	if err != nil {
		return out, err
	}
	raw, err := a.http.Do(ctx, "GET", path, nil)
	if err != nil {
		return out, err
	}
	err = client.Decode(raw, &out)
	return out, err
}

// Read returns the group with its members. The group payload has no member
// list, so they come from GET /v1/user-groups/{id}/members, a preview operation.
// A group that does not exist returns ErrNotFound before any member is requested.
func (a API) Read(ctx context.Context, id string) (Response, error) {
	out, err := a.GetGroup(ctx, id)
	if err != nil {
		return out, err
	}
	out.UserIds, err = a.members(ctx, id)
	// A 404 here is not "the group is gone", which the group call already answered.
	if errors.Is(err, client.ErrNotFound) {
		err = fmt.Errorf("listing members of user group %s: %s answered not found: %v", id, endpoint+"/"+id+membersSuffix, err)
	}
	return out, err
}

func (a API) members(ctx context.Context, groupID string) ([]string, error) {
	base, err := groupPath(groupID)
	if err != nil {
		return nil, err
	}
	var ids []string
	seen := map[string]bool{}
	cursor := ""

	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("user group %s returned more than %d pages of members; refusing to keep paging", groupID, maxPages)
		}

		q := url.Values{}
		q.Set("limit", strconv.Itoa(pageSize))
		q.Set("includeTotalCount", "false")
		if cursor != "" {
			q.Set("cursor", cursor)
		}

		raw, err := a.http.Do(ctx, "GET", base+membersSuffix+"?"+q.Encode(), nil, client.Header{Key: previewHeader, Value: previewFeature})
		if err != nil {
			return nil, err
		}
		var decoded membersPage
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, fmt.Errorf("decoding members of user group %s page %d: %w", groupID, page, err)
		}
		for _, m := range decoded.Data {
			if !seen[m.Id] { // a shifting cursor window can repeat a member across pages
				seen[m.Id] = true
				ids = append(ids, m.Id)
			}
		}

		if !decoded.PageInfo.HasNextPage {
			return ids, nil
		}
		if decoded.PageInfo.Cursor == nil || *decoded.PageInfo.Cursor == "" {
			return nil, fmt.Errorf("user group %s page %d has more members but no cursor; refusing to return a partial list", groupID, page)
		}
		cursor = *decoded.PageInfo.Cursor
	}
}

// IDsByName returns the ids of the groups named exactly name, including case.
// The list endpoint has no name filter, so every group is paged through. Names
// are not unique: groups synced from SSO can share a name with each other and
// with a local group.
func (a API) IDsByName(ctx context.Context, name string) ([]string, error) {
	var ids []string
	seen := map[string]bool{}
	cursor := ""

	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("listing user groups returned more than %d pages; refusing to keep paging", maxPages)
		}

		q := url.Values{}
		q.Set("limit", strconv.Itoa(pageSize))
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
			return nil, fmt.Errorf("decoding user groups page %d: %w", page, err)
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
			return nil, fmt.Errorf("user groups page %d has more groups but no cursor; refusing to return a partial list", page)
		}
		cursor = *decoded.PageInfo.Cursor
	}
}

func (a API) Update(ctx context.Context, id string, body UpdateBody) error {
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
