// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

const endpoint = "/v1/policy/access-and-data/rules"

// API is the HTTP layer: four calls, each a request and a decode, and nothing
// else. Sequencing lives in resource.go; conversion in body.go and state.go.
type API struct{ http *client.Client }

// NewAPI is exported for the acceptance tests, which reach the API directly.
func NewAPI(c *client.Client) API { return API{http: c} }

// Create returns the resolved rule the server stored, in the GET shape, carrying the new id.
// resource.go still reads the rule back: state comes from the read, checked against this.
func (a API) Create(ctx context.Context, body Body) (Response, error) {
	return a.resolve(ctx, "POST", endpoint, body)
}

func (a API) Read(ctx context.Context, id string) (Response, error) {
	var out Response
	raw, err := a.http.Do(ctx, "GET", endpoint+"/"+id, nil)
	if err != nil {
		return out, err
	}
	if err := client.Decode(raw, &out); err != nil {
		return out, err
	}
	out.dropEmptySaasSpecificLists() // TW-58085: temporary, see emptysaaslists.go
	return out, nil
}

// Update returns the resolved rule the server stored, in the GET shape.
func (a API) Update(ctx context.Context, id string, body Body) (Response, error) {
	return a.resolve(ctx, "PUT", endpoint+"/"+id, body)
}

func (a API) Delete(ctx context.Context, id string) error {
	_, err := a.http.Do(ctx, "DELETE", endpoint+"/"+id, nil)
	return err
}

// DryRunCreate asks the server to resolve a create without saving it.
// The returned id is client.DryRunSentinelID.
func (a API) DryRunCreate(ctx context.Context, body Body) (Response, error) {
	return a.resolve(ctx, "POST", endpoint+dryRunQuery, body)
}

// DryRunUpdate asks the server to resolve a full replace without saving it.
func (a API) DryRunUpdate(ctx context.Context, id string, body Body) (Response, error) {
	return a.resolve(ctx, "PUT", endpoint+"/"+id+dryRunQuery, body)
}

const dryRunQuery = "?dryRun=true"

// resolve sends a write, dry run or not, and returns the resolved rule in the GET shape.
func (a API) resolve(ctx context.Context, method, path string, body Body) (Response, error) {
	var out Response
	raw, err := a.http.Do(ctx, method, path, body)
	if err != nil {
		return out, err
	}
	if err := client.Decode(raw, &out); err != nil {
		return out, err
	}
	out.toGetShape()
	return out, nil
}
