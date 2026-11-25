// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// RuleWriter sends a rule's writes, dry run or not, and decodes the resolved rule every one of them
// returns. B is the request body and R the response.
type RuleWriter[B, R any] struct {
	HTTP     *client.Client
	Endpoint string
	// ToGetShape turns a decoded write response into the shape a GET returns, so a resolved rule
	// and a read go through the same state conversion. Nil leaves the response as decoded.
	ToGetShape func(*R)
}

// Create returns the resolved rule the server stored, carrying the new id.
func (w RuleWriter[B, R]) Create(ctx context.Context, body B) (R, error) {
	return w.write(ctx, "POST", w.Endpoint, body)
}

// Update returns the resolved rule the server stored.
func (w RuleWriter[B, R]) Update(ctx context.Context, id string, body B) (R, error) {
	return w.write(ctx, "PUT", w.Endpoint+"/"+id, body)
}

// DryRunCreate asks the server to resolve a create without saving it.
// The returned id is client.DryRunSentinelID.
func (w RuleWriter[B, R]) DryRunCreate(ctx context.Context, body B) (R, error) {
	return w.write(ctx, "POST", w.Endpoint+client.DryRunQuery, body)
}

// DryRunUpdate asks the server to resolve a full replace without saving it.
func (w RuleWriter[B, R]) DryRunUpdate(ctx context.Context, id string, body B) (R, error) {
	return w.write(ctx, "PUT", w.Endpoint+"/"+id+client.DryRunQuery, body)
}

func (w RuleWriter[B, R]) write(ctx context.Context, method, path string, body B) (R, error) {
	var out R
	raw, err := w.HTTP.Do(ctx, method, path, body)
	if err != nil {
		return out, err
	}
	if err := client.Decode(raw, &out); err != nil {
		return out, err
	}
	if w.ToGetShape != nil {
		w.ToGetShape(&out)
	}
	return out, nil
}
