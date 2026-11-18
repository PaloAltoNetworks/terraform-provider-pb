// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import "github.com/hashicorp/terraform-plugin-framework/types"

// Hand-written rather than the generated model: items is not in the spec.
type Model struct {
	Id    types.String `tfsdk:"id"`
	Name  types.String `tfsdk:"name"`
	Items []ItemModel  `tfsdk:"items"`
}

type ItemModel struct {
	Id   types.String `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
}

type Body struct {
	Name string `json:"name"`
}

type Response struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

// One entry in the live policy order.
type PolicyItem struct {
	Type    string      `json:"type"`
	Id      string      `json:"id"`
	Name    string      `json:"name"`
	Section *SectionRef `json:"section"`
}

type SectionRef struct {
	Id string `json:"id"`
}

type listPage struct {
	PageInfo struct {
		HasNextPage bool    `json:"hasNextPage"`
		Cursor      *string `json:"cursor"`
	} `json:"pageInfo"`
	Data []PolicyItem `json:"data"`
}

// PositionsBody is the section-scoped PUT positions request: rule ids, in order.
type PositionsBody struct {
	Positions []string `json:"positions"`
}
