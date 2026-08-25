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

type deviceGroupClient struct{ http *client.Client }

const deviceGroupPath = "/v1/device-groups"

// deviceGroupWriteResponse is what POST and PUT return: the id only, alongside a
// deprecated duplicate that the schema ignores.
type deviceGroupWriteResponse struct {
	Id string `json:"id"`
}

func (c deviceGroupClient) CreateDeviceGroup(ctx context.Context, body deviceGroupBody) (string, error) {
	raw, err := c.http.Do(ctx, "POST", deviceGroupPath, body)
	if err != nil {
		return "", err
	}
	var out deviceGroupWriteResponse
	if err := shared.Decode(raw, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}

func (c deviceGroupClient) GetDeviceGroup(ctx context.Context, id string) (deviceGroupAPIResponse, error) {
	var out deviceGroupAPIResponse
	raw, err := c.http.Do(ctx, "GET", deviceGroupPath+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, shared.Decode(raw, &out)
}

func (c deviceGroupClient) UpdateDeviceGroup(ctx context.Context, id string, body deviceGroupBody) error {
	_, err := c.http.Do(ctx, "PUT", deviceGroupPath+"/"+id, body)
	return err
}

func (c deviceGroupClient) DeleteDeviceGroup(ctx context.Context, id string) error {
	_, err := c.http.Do(ctx, "DELETE", deviceGroupPath+"/"+id, nil)
	return err
}

// deviceGroupPage is one page of the list endpoint. Pagination lives beside the
// data envelope rather than inside it, so this is decoded directly rather than
// through shared.Decode.
type deviceGroupPage struct {
	Data     []deviceGroupAPIResponse `json:"data"`
	PageInfo struct {
		HasNextPage bool   `json:"hasNextPage"`
		Cursor      string `json:"cursor"`
	} `json:"pageInfo"`
}

// ListDeviceGroups walks every page and returns all groups, along with the
// pageInfo of the final page.
//
// The data source exposes page_info, but paging is not the practitioner's job:
// a data source that returned only the first hundred groups would silently omit
// the rest, and there is no way to express "fetch the next page" in HCL.
func (c deviceGroupClient) ListDeviceGroups(ctx context.Context) ([]deviceGroupAPIResponse, bool, string, error) {
	var (
		all         []deviceGroupAPIResponse
		cursor      string
		hasNextPage bool
	)
	for {
		path := deviceGroupPath + "?limit=100"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		raw, err := c.http.Do(ctx, "GET", path, nil)
		if err != nil {
			return nil, false, "", err
		}
		var page deviceGroupPage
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
