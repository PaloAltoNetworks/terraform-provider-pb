// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

const endpoint = "/v1/policy/customization/sections"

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
	return out.Id, nil
}

func (a API) Read(ctx context.Context, id string) (Response, error) {
	var out Response
	raw, err := a.http.Do(ctx, "GET", endpoint+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, client.Decode(raw, &out)
}

// PATCH, not PUT: an omitted field keeps its current value, and it is what
// generator_config.yml points update at.
func (a API) Update(ctx context.Context, id string, body Body) error {
	_, err := a.http.Do(ctx, "PATCH", endpoint+"/"+id, body)
	return err
}

func (a API) Delete(ctx context.Context, id string) error {
	_, err := a.http.Do(ctx, "DELETE", endpoint+"/"+id, nil)
	return err
}
