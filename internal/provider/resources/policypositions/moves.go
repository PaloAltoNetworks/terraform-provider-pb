// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"fmt"
	"strings"
)

// The ordering logic, with no framework types and no network. Everything here is
// a pure function of the declared list and the live policy order, which is what
// makes it testable without a tenant — moves_test.go covers it.
//
// This resource pins the *relative* order of the declared subset only. Rules the
// configuration does not mention are left where they are and are never reported
// as drift, so a policy can be adopted incrementally.

// MaxMoves is the API's cap on a single PATCH. Splitting across calls is not an
// option: each call is atomic on its own, so two calls could leave the policy
// half-reordered with no way to roll back.
const MaxMoves = 100

// Item is one declared entry. SectionId is "" for a top-level rule and for a
// section — sections always live at top level.
type Item struct {
	Type      string
	Id        string
	SectionId string
}

const (
	TypeRule    = "Rule"
	TypeSection = "Section"
)

// Validate checks the declared list on its own, before anything is fetched.
func Validate(declared []Item) error {
	if len(declared) == 0 {
		return fmt.Errorf("positions must not be empty")
	}

	seen := make(map[string]struct{}, len(declared))
	for _, d := range declared {
		if d.Type != TypeRule && d.Type != TypeSection {
			return fmt.Errorf("item %q has type %q, expected %q or %q", d.Id, d.Type, TypeRule, TypeSection)
		}
		if _, dup := seen[d.Id]; dup {
			return fmt.Errorf("item %q is listed more than once", d.Id)
		}
		seen[d.Id] = struct{}{}
		if d.Type == TypeSection && d.SectionId != "" {
			return fmt.Errorf("section %q must not set section_id: a section is always top level", d.Id)
		}
	}
	return validateCorrectSectionChildren(declared)
}

// validateCorrectSectionChildren enforces that a declared section's rules form
// one unbroken run immediately after it.
//
// The API keeps each section as a single block and only ever reorders within one
// container, so any other layout describes an arrangement the policy cannot
// reach. Rejecting it here gives a clear message instead of an apply that
// reports success and leaves the order looking wrong.
//
// One pass, tracking the container the walk is currently inside. A section
// header opens its container; a top-level rule closes whatever was open. A rule
// naming any other container is misplaced — which covers a rule listed before
// its header just as much as one listed after the block.
func validateCorrectSectionChildren(declared []Item) error {
	declaredSections := make(map[string]struct{})
	for _, d := range declared {
		if d.Type == TypeSection {
			declaredSections[d.Id] = struct{}{}
		}
	}

	current := "" // "" is top level
	for _, d := range declared {
		if d.Type == TypeSection {
			current = d.Id
			continue
		}
		if d.SectionId == "" {
			current = "" // a top-level rule closes the section block
			continue
		}
		if d.SectionId == current {
			continue
		}
		if _, ok := declaredSections[d.SectionId]; !ok {
			return fmt.Errorf(
				"rule %q declares section %q, which is not listed in positions: "+
					"list the section itself before its rules",
				d.Id, d.SectionId)
		}
		return fmt.Errorf(
			"rule %q declares section %q but does not immediately follow that section: "+
				"a section's rules must be listed as one unbroken block right after it",
			d.Id, d.SectionId)
	}
	return nil
}

// MissingFromLive returns declared ids absent from the live policy, in declared
// order. Checked before any move is sent: a move naming an id that does not
// exist fails the whole atomic batch with an opaque message, so the resource
// says which id up front.
func MissingFromLive(declared []Item, live []PolicyItem) []string {
	present := make(map[string]struct{}, len(live))
	for _, l := range live {
		present[l.Id] = struct{}{}
	}
	var missing []string
	for _, d := range declared {
		if _, ok := present[d.Id]; !ok {
			missing = append(missing, d.Id)
		}
	}
	return missing
}

// MembershipMismatches returns declared items whose section_id disagrees with
// the live policy, formatted for a diagnostic.
//
// This resource manages order, not membership: moving a rule between sections is
// a change to the rule, so it belongs to the rule resource. Rejecting the
// mismatch is better than silently moving the rule, and better than leaving a
// diff that can never resolve.
func MembershipMismatches(declared []Item, live []PolicyItem) []string {
	liveByID := make(map[string]PolicyItem, len(live))
	for _, l := range live {
		liveByID[l.Id] = l
	}

	var out []string
	for _, d := range declared {
		l, ok := liveByID[d.Id]
		if !ok || d.Type == TypeSection {
			continue
		}
		liveSection := ""
		if l.Section != nil {
			liveSection = l.Section.Id
		}
		if liveSection != d.SectionId {
			out = append(out, fmt.Sprintf("%s: declared in %s, live in %s",
				d.Id, describeSection(d.SectionId), describeSection(liveSection)))
		}
	}
	return out
}

func describeSection(id string) string {
	if id == "" {
		return "no section (top level)"
	}
	return "section " + id
}

// ManagedRelativeOrder returns the declared ids in the order they currently
// appear live, skipping ids that are not live. `live` must already be in policy
// order.
func ManagedRelativeOrder(declared []Item, live []PolicyItem) []string {
	want := make(map[string]struct{}, len(declared))
	for _, d := range declared {
		want[d.Id] = struct{}{}
	}
	out := make([]string, 0, len(declared))
	seen := make(map[string]struct{}, len(declared))
	for _, l := range live {
		if _, ok := want[l.Id]; !ok {
			continue
		}
		if _, dup := seen[l.Id]; dup { // guard a malformed live list
			continue
		}
		seen[l.Id] = struct{}{}
		out = append(out, l.Id)
	}
	return out
}

// Converged reports whether the declared ids already appear live in exactly the
// declared relative order. When true no moves are needed, which is what keeps a
// no-op apply from producing an audit event per rule.
func Converged(declared []Item, live []PolicyItem) bool {
	got := ManagedRelativeOrder(declared, live)
	if len(got) != len(declared) {
		return false
	}
	for i, d := range declared {
		if got[i] != d.Id {
			return false
		}
	}
	return true
}

// Compute builds the moves that pin the declared relative order.
//
// Within each container the first declared item is left alone and every later
// one is placed immediately after its predecessor. Leaving the first item where
// it is matters: "top" would hoist the managed block above any unmanaged rules
// sharing the container, which is exactly the interference the subset model
// exists to avoid.
//
// Only relative order is expressed, so the result is a pure function of the
// declared list. Callers must check Converged first — this rebuilds the whole
// chain rather than computing a minimal edit, so running it on an already-sorted
// policy would issue one pointless move per item. Minimising the move set is
// deliberately left for later; see README.md.
func Compute(declared []Item) ([]Move, error) {
	prev := map[string]Item{} // container id ("" = top level) -> previous declared item

	var moves []Move
	for _, d := range declared {
		container := d.SectionId
		if d.Type == TypeSection {
			container = "" // sections are top level, and carry their rules with them
		}

		if p, ok := prev[container]; ok {
			moves = append(moves, Move{
				Subject: Ref{Type: d.Type, Id: d.Id},
				Target: Target{
					Position:  "after",
					Anchor:    &Ref{Type: p.Type, Id: p.Id},
					SectionId: sectionPtr(container),
				},
			})
		}
		prev[container] = d
	}

	if len(moves) > MaxMoves {
		return nil, fmt.Errorf(
			"reordering needs %d moves but the API accepts at most %d in one atomic request; "+
				"split the managed set across several %s resources, each covering fewer items",
			len(moves), MaxMoves, strings.TrimSpace("pb_policy_positions"))
	}
	return moves, nil
}

// sectionPtr renders the container for the wire: nil for top level, so the field
// marshals as an explicit null.
func sectionPtr(id string) *string {
	if id == "" {
		return nil
	}
	return &id
}
