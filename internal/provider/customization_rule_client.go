// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

type customizationRuleClient struct{ http *client.Client }

const customizationRulePath = "/v1/policy/customization/rules"

// CreateCustomizationRule POSTs a new rule and returns its id; the response carries
// nothing else.
func (c customizationRuleClient) CreateCustomizationRule(ctx context.Context, body customizationRuleBody) (string, error) {
	var out struct {
		Id string `json:"id"`
	}
	raw, err := c.http.Do(ctx, "POST", customizationRulePath, body)
	if err != nil {
		return "", err
	}
	if err := shared.Decode(raw, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}

func (c customizationRuleClient) GetCustomizationRule(ctx context.Context, id string) (customizationRuleAPIResponse, error) {
	var out customizationRuleAPIResponse
	raw, err := c.http.Do(ctx, "GET", customizationRulePath+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, shared.Decode(raw, &out)
}

func (c customizationRuleClient) UpdateCustomizationRule(ctx context.Context, id string, body customizationRuleBody) error {
	_, err := c.http.Do(ctx, "PUT", customizationRulePath+"/"+id, body)
	return err
}

func (c customizationRuleClient) DeleteCustomizationRule(ctx context.Context, id string) error {
	_, err := c.http.Do(ctx, "DELETE", customizationRulePath+"/"+id, nil)
	return err
}
