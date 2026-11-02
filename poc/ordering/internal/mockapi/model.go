// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package mockapi is an in-process stand-in for the policy API, persisted to a
// local JSON file. It is shaped like the real API: rules and sections have no
// name, only a description, and a policy is one flat list of them in
// evaluation order, each with a stored position.
package mockapi

// Item types, spelled as the real API spells them.
const (
	TypeRule    = "Rule"
	TypeSection = "Section"
)

// Item is a rule or a section: both are siblings in the one list a policy
// stores. Position is the item's index in that list, so positions are always
// 0, 1, 2... with no gaps, and a section's rules follow it directly:
//
//	0 rule    "allow admins"
//	1 section "engineering"
//	2 rule    "github"          sectionId = the section above
//	3 rule    "ssh bastion"     sectionId = the section above
//	4 rule    "default deny"    top level again
type Item struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Position    int    `json:"position"`
	Description string `json:"description"`
	// Rules only. Empty for a rule at the top level.
	SectionID string `json:"sectionId,omitempty"`
	// Rules only.
	Enabled *bool  `json:"enabled,omitempty"`
	Action  string `json:"action,omitempty"`
}

func (it Item) IsRule() bool { return it.Type == TypeRule }

// IsEnabled is false for anything but an enabled rule.
func (it Item) IsEnabled() bool { return it.Enabled != nil && *it.Enabled }

type Policy struct {
	Name  string `json:"name"`
	Items []Item `json:"items"`
}

// The whole data file.
type state struct {
	Policies map[string]*Policy `json:"policies"`
}

type RuleInput struct {
	Description string
	Enabled     bool
	Action      string
}

type SectionInput struct {
	Description string
}

// PositionEntry is one item of a policy reorder, shaped like an entry of the
// real API's positions request. SectionID is the section above a rule that sits
// in one, and is empty for a section and for a rule at the top level.
type PositionEntry struct {
	Type      string
	ID        string
	SectionID string
}

// OrderEntry is one row of the policy listing, shaped like an item of the real
// GetSecurityPolicy response (RestrictedPolicyItem): sections and rules in one
// list, each rule pointing at its section.
//
// Like the real rule summary, a row carries no action: reading that takes a
// GetRule per rule.
type OrderEntry struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Description string `json:"description"`
	Position    int    `json:"position"`
	// Rules only. The real API reports it as mode active/disabled.
	Enabled *bool `json:"enabled,omitempty"`
	// Rules only; "" at the top level.
	SectionID string `json:"section_id,omitempty"`
}

// Page is one page of ListPolicy, with the real API's pageInfo fields.
type Page struct {
	Items       []OrderEntry
	HasNextPage bool
	// Opaque; pass it back to get the next page. "" when there is none.
	Cursor string
	// Total number of rows across all pages. Set on the first page only, as
	// the real API does by default.
	TotalCount *int
}
