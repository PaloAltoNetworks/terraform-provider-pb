// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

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
