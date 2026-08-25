// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"net/url"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

type userGroupClient struct{ http *client.Client }

const userGroupPath = "/v1/user-groups"

func (c userGroupClient) CreateUserGroup(ctx context.Context, body userGroupCreateBody) (userGroupAPIResponse, error) {
	var out userGroupAPIResponse
	raw, err := c.http.Do(ctx, "POST", userGroupPath, body)
	if err != nil {
		return out, err
	}
	return out, shared.Decode(raw, &out)
}

func (c userGroupClient) GetUserGroup(ctx context.Context, id string) (userGroupAPIResponse, error) {
	var out userGroupAPIResponse
	raw, err := c.http.Do(ctx, "GET", userGroupPath+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, shared.Decode(raw, &out)
}

func (c userGroupClient) UpdateUserGroup(ctx context.Context, id string, body userGroupUpdateBody) error {
	_, err := c.http.Do(ctx, "PUT", userGroupPath+"/"+id, body)
	return err
}

func (c userGroupClient) DeleteUserGroup(ctx context.Context, id string) error {
	_, err := c.http.Do(ctx, "DELETE", userGroupPath+"/"+id, nil)
	return err
}

// ListMembers returns the user IDs belonging to a group.
//
// GET /v1/user-groups/{id} does not include membership, so it is read from the
// users collection filtered by group. Without this, Read cannot detect membership
// drift and an imported group comes back with user_ids null.
func (c userGroupClient) ListMembers(ctx context.Context, groupID string) ([]string, error) {
	var (
		ids    []string
		cursor string
	)
	for {
		path := "/v1/users?limit=100&groupId=" + url.QueryEscape(groupID)
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		raw, err := c.http.Do(ctx, "GET", path, nil)
		if err != nil {
			return nil, err
		}
		// Decoded directly rather than via shared.Decode: pagination lives beside
		// the data envelope, not inside it.
		var page struct {
			Data []struct {
				Id string `json:"id"`
			} `json:"data"`
			PageInfo struct {
				HasNextPage bool   `json:"hasNextPage"`
				Cursor      string `json:"cursor"`
			} `json:"pageInfo"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, err
		}
		for _, u := range page.Data {
			ids = append(ids, u.Id)
		}
		if !page.PageInfo.HasNextPage || page.PageInfo.Cursor == "" {
			return ids, nil
		}
		cursor = page.PageInfo.Cursor
	}
}

// userGroupPage is one page of the list endpoint. Pagination sits beside the
// data envelope rather than inside it, so this is decoded directly.
type userGroupPage struct {
	Data     []userGroupAPIResponse `json:"data"`
	PageInfo struct {
		HasNextPage bool   `json:"hasNextPage"`
		Cursor      string `json:"cursor"`
	} `json:"pageInfo"`
}

// ListUserGroups walks every page and returns all groups, with the pageInfo of
// the final page. Paging is not the practitioner's job: a data source that
// returned only the first page would silently omit the rest, and HCL cannot ask
// for the next one.
func (c userGroupClient) ListUserGroups(ctx context.Context) ([]userGroupAPIResponse, bool, string, error) {
	var (
		all         []userGroupAPIResponse
		cursor      string
		hasNextPage bool
	)
	for {
		path := userGroupPath + "?limit=100"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		raw, err := c.http.Do(ctx, "GET", path, nil)
		if err != nil {
			return nil, false, "", err
		}
		var page userGroupPage
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, false, "", err
		}
		all = append(all, page.Data...)

		hasNextPage, cursor = page.PageInfo.HasNextPage, page.PageInfo.Cursor
		if !hasNextPage || cursor == "" {
			return all, hasNextPage, cursor, nil
		}
	}
}
