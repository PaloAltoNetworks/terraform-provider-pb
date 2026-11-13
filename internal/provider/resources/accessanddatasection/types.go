// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import "github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"

type Body struct {
	Name string `json:"name"`

	// Positioning is where a new section goes. It is sent on create only, never on an update.
	Positioning *Positioning `json:"positioning,omitempty"`
}

// Positioning is the API's placement directive of a section being created.
type Positioning struct {
	Target PositioningTarget `json:"target"`
}

// PositioningTarget places a section at the bottom of the policy, above the default rule.
type PositioningTarget struct {
	Position string `json:"position"`
}

type Response struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

// policy is the policy the section is in, for the lock its writers take.
const policy = shared.PolicyAccessAndData
