// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
)

const path = "/v1/user-groups"

// API implements core.API. Four calls and no logic — anything conditional
// belongs in body.go or state.go, where it is unit testable.
type API struct{ http *client.Client }

var _ core.API[Body, Response] = API{}

// NewAPI is exported for the acceptance tests, which reach the API directly.
func NewAPI(c *client.Client) API { return API{http: c} }

// Create returns the new id; the engine re-reads to build state.
func (a API) Create(ctx context.Context, body Body) (string, error) {
	raw, err := a.http.Do(ctx, "POST", path, body)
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
	raw, err := a.http.Do(ctx, "GET", path+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, client.Decode(raw, &out)
}

func (a API) Update(ctx context.Context, id string, body Body) error {
	_, err := a.http.Do(ctx, "PUT", path+"/"+id, body)
	return err
}

func (a API) Delete(ctx context.Context, id string) error {
	_, err := a.http.Do(ctx, "DELETE", path+"/"+id, nil)
	return err
}
