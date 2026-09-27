// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

// One entry in the live policy order. Only what this resource needs is decoded:
// anything more would be a second owner for a field the rule resource owns.
type PolicyItem struct {
	Type     string      `json:"type"` // "Rule" or "Section"
	Id       string      `json:"id"`
	Name     string      `json:"name"`
	Position int64       `json:"position"`
	Section  *SectionRef `json:"section"` // rules only; null for a top-level rule
}

// A pointer on PolicyItem: "" and "no section" must stay distinguishable.
type SectionRef struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

// One page; the client follows pageInfo.cursor until hasNextPage is false.
type listPage struct {
	PageInfo struct {
		HasNextPage bool    `json:"hasNextPage"`
		Cursor      *string `json:"cursor"`
	} `json:"pageInfo"`
	Data []PolicyItem `json:"data"`
}

// An ordered list of moves, applied atomically.
type Body struct {
	Moves []Move `json:"moves"`
}

// A Section subject carries its child rules with it.
type Move struct {
	Subject Ref    `json:"subject"`
	Target  Target `json:"target"`
}

type Ref struct {
	Type string `json:"type"` // "Rule" or "Section"
	Id   string `json:"id"`
}

// SectionId is the container the subject ends up in, null for top level. No
// omitempty: the API's own example sends an explicit null. Anchor has omitempty
// because it is forbidden for "top"/"bottom".
type Target struct {
	Position  string  `json:"position"` // top, bottom, before, after
	Anchor    *Ref    `json:"anchor,omitempty"`
	SectionId *string `json:"sectionId"`
}

// Response is what PATCH positions returns.
type Response struct {
	Message      string `json:"message"`
	ItemsUpdated int64  `json:"itemsUpdated"`
}
