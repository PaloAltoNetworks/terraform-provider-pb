// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

type securityRuleClient struct{ http *client.Client }

const securityRulePath = "/v1/policy/security/rules"

func (c securityRuleClient) CreateSecurityRule(ctx context.Context, body securityRuleBody) (string, error) {
	var resp struct {
		Id string `json:"id"`
	}
	raw, err := c.http.Do(ctx, "POST", securityRulePath, body)
	if err != nil {
		return "", err
	}
	if err := shared.Decode(raw, &resp); err != nil {
		return "", err
	}
	return resp.Id, nil
}

func (c securityRuleClient) GetSecurityRule(ctx context.Context, id string) (securityRuleAPIResponse, error) {
	var out securityRuleAPIResponse
	raw, err := c.http.Do(ctx, "GET", securityRulePath+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, shared.Decode(raw, &out)
}

func (c securityRuleClient) UpdateSecurityRule(ctx context.Context, id string, body securityRuleBody) error {
	_, err := c.http.Do(ctx, "PUT", securityRulePath+"/"+id, body)
	return err
}

func (c securityRuleClient) DeleteSecurityRule(ctx context.Context, id string) error {
	_, err := c.http.Do(ctx, "DELETE", securityRulePath+"/"+id, nil)
	return err
}
