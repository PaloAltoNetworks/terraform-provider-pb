// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

type accessDataRuleClient struct{ http *client.Client }

const accessDataRulePath = "/v1/policy/access-and-data/rules"

// CreateAccessAndDataRule POSTs a new rule and returns its id; the response carries
// nothing else.
func (c accessDataRuleClient) CreateAccessAndDataRule(ctx context.Context, body accessDataRuleBody) (string, error) {
	var out struct {
		Id string `json:"id"`
	}
	raw, err := c.http.Do(ctx, "POST", accessDataRulePath, body)
	if err != nil {
		return "", err
	}
	if err := shared.Decode(raw, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}

func (c accessDataRuleClient) GetAccessAndDataRule(ctx context.Context, id string) (accessAndDataRuleAPIResponse, error) {
	var out accessAndDataRuleAPIResponse
	raw, err := c.http.Do(ctx, "GET", accessDataRulePath+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, shared.Decode(raw, &out)
}

func (c accessDataRuleClient) UpdateAccessAndDataRule(ctx context.Context, id string, body accessDataRuleBody) error {
	_, err := c.http.Do(ctx, "PUT", accessDataRulePath+"/"+id, body)
	return err
}

func (c accessDataRuleClient) DeleteAccessAndDataRule(ctx context.Context, id string) error {
	_, err := c.http.Do(ctx, "DELETE", accessDataRulePath+"/"+id, nil)
	return err
}
