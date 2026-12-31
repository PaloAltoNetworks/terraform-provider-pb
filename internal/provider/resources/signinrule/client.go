// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

// endpoint is this resource's collection. shared.SignInPath is the family base;
// the rules collection hangs off it.
const endpoint = shared.SignInPath + "/rules"

// API is the HTTP layer: four calls, each a request and a decode, and nothing
// else. Sequencing lives in resource.go; conversion in body.go and state.go.
type API struct{ http *client.Client }

// NewAPI builds the client. Exported for the acceptance tests, which have to
// reach the API without going through Terraform to check destruction and to
// introduce drift.
func NewAPI(c *client.Client) API { return API{http: c} }

// Create POSTs a new rule and returns its id; the response carries nothing else,
// so the engine re-reads to build state.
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

func (a API) Update(ctx context.Context, id string, body Body) error {
	_, err := a.http.Do(ctx, "PUT", endpoint+"/"+id, body)
	return err
}

func (a API) Delete(ctx context.Context, id string) error {
	_, err := a.http.Do(ctx, "DELETE", endpoint+"/"+id, nil)
	return err
}
