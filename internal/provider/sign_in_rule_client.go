// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

type signInRuleClient struct{ http *client.Client }

const signInRulePath = "/v1/policy/sign-in/rules"

// CreateSignInRule POSTs a new rule and returns its id; the response carries
// nothing else.
func (c signInRuleClient) CreateSignInRule(ctx context.Context, body signInRuleBody) (string, error) {
	var out struct {
		Id string `json:"id"`
	}
	raw, err := c.http.Do(ctx, "POST", signInRulePath, body)
	if err != nil {
		return "", err
	}
	if err := shared.Decode(raw, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}

func (c signInRuleClient) GetSignInRule(ctx context.Context, id string) (signInRuleAPIResponse, error) {
	var out signInRuleAPIResponse
	raw, err := c.http.Do(ctx, "GET", signInRulePath+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, shared.Decode(raw, &out)
}

func (c signInRuleClient) UpdateSignInRule(ctx context.Context, id string, body signInRuleBody) error {
	_, err := c.http.Do(ctx, "PUT", signInRulePath+"/"+id, body)
	return err
}

func (c signInRuleClient) DeleteSignInRule(ctx context.Context, id string) error {
	_, err := c.http.Do(ctx, "DELETE", signInRulePath+"/"+id, nil)
	return err
}
