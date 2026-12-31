// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

const endpoint = "/v1/policy/access-and-data/rules"

// API is the HTTP layer: calls that are each a request and a decode, and nothing
// else. Sequencing lives in resource.go; conversion in body.go and state.go.
type API struct{ http *client.Client }

// NewAPI is exported for the acceptance tests, which reach the API directly.
func NewAPI(c *client.Client) API { return API{http: c} }

// writer is the shared write path: the four calls that return the resolved rule, in the GET shape.
func (a API) writer() shared.RuleWriter[Body, Response] {
	return shared.RuleWriter[Body, Response]{HTTP: a.http, Endpoint: endpoint, ToGetShape: (*Response).toGetShape}
}

// Create returns the resolved rule the server stored, in the GET shape, carrying the new id.
// resource.go uses only the id: state comes from the GET that follows.
func (a API) Create(ctx context.Context, body Body) (Response, error) {
	return a.writer().Create(ctx, body)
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
	out.dropEmptySaasSpecificLists()    // TW-58085: temporary, see emptysaaslists.go
	out.dropEmptyTenantConditionLists() // TW-60476: temporary, see emptysaaslists.go
	return out, nil
}

// Update returns the resolved rule the server stored, in the GET shape.
func (a API) Update(ctx context.Context, id string, body Body) (Response, error) {
	return a.writer().Update(ctx, id, body)
}

func (a API) Delete(ctx context.Context, id string) error {
	_, err := a.http.Do(ctx, "DELETE", endpoint+"/"+id, nil)
	return err
}

// DryRunCreate asks the server to resolve a create without saving it.
// The returned id is client.DryRunSentinelID.
func (a API) DryRunCreate(ctx context.Context, body Body) (Response, error) {
	return a.writer().DryRunCreate(ctx, body)
}

// DryRunUpdate asks the server to resolve a full replace without saving it.
func (a API) DryRunUpdate(ctx context.Context, id string, body Body) (Response, error) {
	return a.writer().DryRunUpdate(ctx, id, body)
}
