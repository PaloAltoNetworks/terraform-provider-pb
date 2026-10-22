// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package mockapi is an in-process stand-in for the policy API, persisted to a
// local JSON file. Its core tier mirrors what the real API does today; its
// extension tier adds what some PoC options need and the real API lacks. Every
// call is tagged with its tier in the call log, which is the evidence for
// "works with today's API".
package mockapi

// Item types, spelled as the real API spells them.
const (
	TypeRule    = "Rule"
	TypeSection = "Section"
)

// Ordering is how a policy keeps its order. Manual is today's API: order is
// changed only by moves. Position is the extension: every item carries a
// stored sparse number and each container is kept sorted by it.
type Ordering string

const (
	OrderingManual   Ordering = "manual"
	OrderingPosition Ordering = "position"
)

type Rule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	Action      string `json:"action"`
	// Only set when the policy uses OrderingPosition.
	Position *int64 `json:"position,omitempty"`
}

type Section struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Position    *int64 `json:"position,omitempty"`
	Rules       []Rule `json:"rules"`
}

// Item is one top-level entry: exactly one of Rule or Section is set.
type Item struct {
	Type    string   `json:"type"`
	Rule    *Rule    `json:"rule,omitempty"`
	Section *Section `json:"section,omitempty"`
}

func (it Item) ID() string {
	if it.Section != nil {
		return it.Section.ID
	}
	return it.Rule.ID
}

func (it Item) Name() string {
	if it.Section != nil {
		return it.Section.Name
	}
	return it.Rule.Name
}

func (it Item) position() *int64 {
	if it.Section != nil {
		return it.Section.Position
	}
	return it.Rule.Position
}

type Policy struct {
	Name     string   `json:"name"`
	Ordering Ordering `json:"ordering"`
	Items    []Item   `json:"items"`
}

// The whole data file.
type state struct {
	Policies map[string]*Policy `json:"policies"`
}

type RuleInput struct {
	Name        string
	Description string
	Enabled     bool
	Action      string
}

type SectionInput struct {
	Name        string
	Description string
}

// Where is the placement keyword of a move or a create, as in the real API.
type Where string

const (
	Top    Where = "top"
	Bottom Where = "bottom"
	Before Where = "before"
	After  Where = "after"
)

// Placement says where an item goes in a manually ordered policy. SectionID ""
// is the top level. Anchor is required for Before/After and must already be in
// the target container.
type Placement struct {
	Where     Where
	Anchor    string
	SectionID string
}

// Move is one entry of an atomic batch. The subject's type is inferred.
type Move struct {
	Subject string
	Target  Placement
}

// OrderEntry is one row of the flat policy listing, shaped like an item of the
// real GetSecurityPolicy response (RestrictedPolicyItem): sections and rules in
// one ordered list, each rule pointing at its section. Index runs 1..N across
// the whole policy, sections and their rules included (the real API calls it
// "position").
//
// Like the real rule summary, a row carries no action: reading that takes a
// GetRule per rule.
type OrderEntry struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Index       int    `json:"index"`
	// Rules only. The real API reports it as mode active/disabled.
	Enabled *bool `json:"enabled,omitempty"`
	// Rules only; "" at the top level.
	SectionID string `json:"section_id,omitempty"`
	// The stored sparse position. Only set with ExtPositions.
	Position *int64 `json:"position,omitempty"`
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

// RuleView is a rule plus where it currently sits.
type RuleView struct {
	Rule
	SectionID string
	Index     int
}

type SectionView struct {
	Section
	Index int
}
