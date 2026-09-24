// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

// PolicyItem is one entry in the live policy order, from GET /v1/policy/{type}.
// Only the fields this resource needs are decoded; the endpoint returns the full
// rule summary and the rest is deliberately ignored, because anything decoded
// here would invite a second owner for a field the rule resource already owns.
type PolicyItem struct {
	Type     string      `json:"type"` // "Rule" or "Section"
	Id       string      `json:"id"`
	Name     string      `json:"name"`
	Position int64       `json:"position"`
	Section  *SectionRef `json:"section"` // rules only; null for a top-level rule
}

// SectionRef is the section a rule belongs to. Null at top level, which is why
// PolicyItem.Section is a pointer: "" and "no section" must stay distinguishable.
type SectionRef struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

// listPage is one page of GET /v1/policy/{type}. The endpoint is paginated, so
// the client follows pageInfo.cursor until hasNextPage is false.
type listPage struct {
	PageInfo struct {
		HasNextPage bool    `json:"hasNextPage"`
		Cursor      *string `json:"cursor"`
	} `json:"pageInfo"`
	Data []PolicyItem `json:"data"`
}

// Body is the PATCH /v1/policy/{type}/positions payload: an ordered list of
// moves applied atomically. If any move fails none are applied, and the failing
// move's index comes back in the error details.
type Body struct {
	Moves []Move `json:"moves"`
}

// Move repositions one rule or section. A Section subject carries its child
// rules with it.
type Move struct {
	Subject Ref    `json:"subject"`
	Target  Target `json:"target"`
}

// Ref names a rule or section by id. Used for both the subject of a move and
// the anchor it is placed against.
type Ref struct {
	Type string `json:"type"` // "Rule" or "Section"
	Id   string `json:"id"`
}

// Target is where the subject goes.
//
// SectionId is the container: the id of the section the subject ends up in, or
// null for top level. It has no omitempty — the API's own example sends an
// explicit null for a top-level move, and an absent key would be relying on the
// server treating the two the same.
//
// Anchor does have omitempty: it is required for "before"/"after" and forbidden
// for "top"/"bottom", so an empty one has to disappear rather than serialise.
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
