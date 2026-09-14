// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/policy"
)

// Body is the POST/PUT payload. Both endpoints take the same shape.
//
// Pointer fields are the optional ones: the pointer is what distinguishes "not
// configured" (omitted) from "set to the zero value". Sending null where the
// practitioner simply did not configure something is how an unrelated attribute
// gets cleared server-side.
//
// Never put a framework type (types.String and friends) in here. It marshals as
// the framework's internal struct and the API answers
// `decode field "name": unexpected byte 123 '{'` — see KNOWN_ISSUES.md #10.
// body_test.go asserts the produced JSON for exactly this reason.
type Body struct {
	Name        string                  `json:"name"`
	Mode        string                  `json:"mode"`
	Action      string                  `json:"action"`
	Description *string                 `json:"description,omitempty"`
	Scope       *policy.ScopeBody       `json:"scope,omitempty"`
	Positioning *policy.PositioningBody `json:"positioning,omitempty"`
}

// Response is the GET body.
//
// Note what is absent: positioning. It is a write-only placement directive, so
// the response carries only the priority it produced. Unlike the other rule
// families there is no controls tree and no policy profile, and action is
// required rather than optional.
type Response struct {
	Id          string             `json:"id"`
	Name        string             `json:"name"`
	Mode        string             `json:"mode"`
	Action      string             `json:"action"`
	Description *string            `json:"description"`
	Scope       policy.ScopeAPI    `json:"scope"`
	Priority    int64              `json:"priority"`
	Section     *policy.SectionRef `json:"section"`
}
