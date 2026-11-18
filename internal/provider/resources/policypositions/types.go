// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import "github.com/hashicorp/terraform-plugin-framework/types"

const (
	TypeRule    = "Rule"
	TypeSection = "Section"
)

type Model struct {
	Id         types.String `tfsdk:"id"`
	PolicyType types.String `tfsdk:"policy_type"`
	Items      []ItemModel  `tfsdk:"items"`
}

type ItemModel struct {
	Type types.String `tfsdk:"type"`
	Id   types.String `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
}

// One entry in the live policy order.
type PolicyItem struct {
	Type       string      `json:"type"`
	Id         string      `json:"id"`
	Name       string      `json:"name"`
	IsBaseline bool        `json:"isBaseline"`
	Position   int64       `json:"position"`
	Section    *SectionRef `json:"section"`
}

type SectionRef struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

type listPage struct {
	PageInfo struct {
		HasNextPage bool    `json:"hasNextPage"`
		Cursor      *string `json:"cursor"`
	} `json:"pageInfo"`
	Data []PolicyItem `json:"data"`
}

// Body is the PUT positions request: every rule and section in the policy, in order.
type Body struct {
	Positions []Position `json:"positions"`
}

type Position struct {
	Type      string  `json:"type"`
	Id        string  `json:"id"`
	SectionId *string `json:"sectionId,omitempty"`
}
