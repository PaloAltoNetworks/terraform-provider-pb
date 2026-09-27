// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import "fmt"

// Pure ordering logic: no framework types, no network.

// MaxMoves is the API's cap on one PATCH. Splitting would break atomicity.
const MaxMoves = 100

// Item is one declared entry, already sorted by Priority. SectionId is "" for
// top level.
type Item struct {
	Priority  int64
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
	if err := validateContiguousPriorities(declared); err != nil {
		return err
	}
	return validateCorrectSectionChildren(declared)
}

// Priorities must be exactly 1..N. The API numbers positions that way — a
// policy's items are a 1-based flat list — so anything else is a numbering the
// server cannot hold, and the value would come straight back changed.
//
// `declared` is already sorted by priority, so this only has to check that the
// nth item is n.
func validateContiguousPriorities(declared []Item) error {
	for i, d := range declared {
		want := int64(i + 1)
		if d.Priority == want {
			continue
		}
		if i > 0 && d.Priority == declared[i-1].Priority {
			return fmt.Errorf("items %q and %q both have priority %d; priorities must be unique",
				declared[i-1].Id, d.Id, d.Priority)
		}
		return fmt.Errorf(
			"item %q has priority %d, expected %d: priorities must run 1..%d with no gaps, "+
				"because that is how the API numbers positions",
			d.Id, d.Priority, want, len(declared))
	}
	return nil
}

// A declared section's rules must form one unbroken run immediately after it:
// the API keeps each section as one block, so any other layout is unreachable.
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
			// Unreachable through the schema — a nested rule's section is
			// declared by construction — but Item is also built by tests and by
			// any future non-nested path.
			return fmt.Errorf("rule %q belongs to section %q, which is not managed", d.Id, d.SectionId)
		}
		return fmt.Errorf(
			"rule %q is in section %q but priority %d puts it outside that section's run: "+
				"a section's rules must be consecutive immediately after it",
			d.Id, d.SectionId, d.Priority)
	}
	return nil
}

// TrailingBaselineID is the tenant's default rule, which the API pins at the
// bottom and refuses to move or anchor on. The policy comes back in position
// order, so it is the last Rule-type item. Returns "" if the policy has none.
func TrailingBaselineID(live []PolicyItem) string {
	for i := len(live) - 1; i >= 0; i-- {
		if live[i].Type == TypeRule {
			return live[i].Id
		}
	}
	return ""
}

// Checked before any move is sent: a missing id fails the whole batch with an
// opaque message, so name it up front.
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

// Declared ids in the order they appear live. `live` must be in policy order.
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

// Membership and relative order both. When true no moves are sent, which keeps a
// no-op apply from writing an audit event per rule.
func Converged(declared []Item, live []PolicyItem) bool {
	container := LiveContainers(live)
	for _, d := range declared {
		if container[d.Id] != declaredContainer(d) {
			return false
		}
	}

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

// Each live item to the section holding it, "" for top level.
func LiveContainers(live []PolicyItem) map[string]string {
	out := make(map[string]string, len(live))
	for _, l := range live {
		if l.Section != nil {
			out[l.Id] = l.Section.Id
		} else {
			out[l.Id] = ""
		}
	}
	return out
}

// Sections cannot nest, so a section is always top level.
func declaredContainer(d Item) string {
	if d.Type == TypeSection {
		return ""
	}
	return d.SectionId
}

// Compute puts the declared items in their declared containers and order.
//
// One pass: a batch applies sequentially, so "after X in section S" works even
// when the move that put X in S is earlier in the same batch. An item first in
// its container is moved only when that container is wrong — "top" would
// otherwise hoist the managed block above unmanaged rules sharing it.
//
// Callers must check Converged first: this rebuilds the whole chain.
func Compute(declared []Item, live []PolicyItem) ([]Move, error) {
	container := LiveContainers(live)
	prev := map[string]Item{} // container -> previous declared item in it

	var moves []Move
	for _, d := range declared {
		want := declaredContainer(d)

		switch p, chained := prev[want]; {
		case chained:
			moves = append(moves, Move{
				Subject: Ref{Type: d.Type, Id: d.Id},
				Target: Target{
					Position:  "after",
					Anchor:    &Ref{Type: p.Type, Id: p.Id},
					SectionId: sectionPtr(want),
				},
			})
		case container[d.Id] != want:
			moves = append(moves, Move{
				Subject: Ref{Type: d.Type, Id: d.Id},
				Target:  Target{Position: "top", SectionId: sectionPtr(want)},
			})
		}
		prev[want] = d
	}

	if len(moves) > MaxMoves {
		return nil, fmt.Errorf(
			"reordering needs %d moves but the API accepts at most %d in one atomic request; "+
				"split the managed set across several pb_policy_positions resources, each covering fewer items",
			len(moves), MaxMoves)
	}
	return moves, nil
}

// nil for top level, so the field marshals as an explicit null.
func sectionPtr(id string) *string {
	if id == "" {
		return nil
	}
	return &id
}
