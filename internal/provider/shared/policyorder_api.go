// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// PolicyAPI is the ordering API of one policy family, an OrderAPI. The families share one shape: the
// policy listing at the base path, PUT base/positions with every item, and PUT base/sections/{id}/positions
// with the rules of one section.
type PolicyAPI struct {
	ListClient
}

var _ OrderAPI = PolicyAPI{}

// NewPolicyAPI is the ordering API of the family whose policy is at base, for example AccessAndDataPath.
func NewPolicyAPI(c *client.Client, base string) PolicyAPI {
	return PolicyAPI{ListClient: ListClient{HTTP: c, Base: base}}
}

type policyPositionsBody struct {
	Positions []OrderEntry `json:"positions"`
}

type sectionPositionsBody struct {
	Positions []string `json:"positions"`
}

// PutPolicyOrder sets the order of the whole policy. The list must hold every rule and section, which the
// API enforces with INCOMPLETE_ARRAY, and the default rule last.
func (a PolicyAPI) PutPolicyOrder(ctx context.Context, entries []OrderEntry) error {
	_, err := a.HTTP.Do(ctx, "PUT", a.Base+"/positions", policyPositionsBody{Positions: entries})
	return err
}

// PutSectionOrder sets the rules of one section from a list of their ids. It must hold every rule the
// section has, and may hold rules from elsewhere in the policy, which move in.
func (a PolicyAPI) PutSectionOrder(ctx context.Context, sectionID string, ruleIDs []string) error {
	_, err := a.HTTP.Do(ctx, "PUT", a.Base+"/sections/"+sectionID+"/positions", sectionPositionsBody{Positions: ruleIDs})
	return err
}
