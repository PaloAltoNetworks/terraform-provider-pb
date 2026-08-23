// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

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
