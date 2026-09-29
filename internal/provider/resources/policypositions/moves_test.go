// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions_test

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/google/go-cmp/cmp"

	pp "github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/policypositions"
)

// seq numbers a declared list, so fixtures do not have to spell priorities out.
// Order in the literal is the intended order.
func seq(items ...pp.Item) []pp.Item {
	for i := range items {
		items[i].Priority = int64(i + 1)
	}
	return items
}

func rule(id, section string) pp.Item {
	return pp.Item{Type: pp.TypeRule, Id: id, SectionId: section}
}

func section(id string) pp.Item { return pp.Item{Type: pp.TypeSection, Id: id} }

// liveRule builds one entry of the policy as the API reports it. A top-level
// rule has a nil Section, which is the distinction the whole resource turns on.
func liveRule(id, sectionID string) pp.PolicyItem {
	it := pp.PolicyItem{Type: pp.TypeRule, Id: id}
	if sectionID != "" {
		it.Section = &pp.SectionRef{Id: sectionID}
	}
	return it
}

func liveSection(id string) pp.PolicyItem { return pp.PolicyItem{Type: pp.TypeSection, Id: id} }

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		declared []pp.Item
		wantErr  string
	}{
		{"top level", seq(rule("a", ""), rule("b", "")), ""},
		{"section then its rules", seq(section("s"), rule("a", "s"), rule("b", "s")), ""},
		{
			// Two sections, each with its own block. Contiguity is per section, so
			// one section's rules ending is not what closes the other's.
			"two sections back to back",
			seq(section("s1"), rule("a", "s1"), section("s2"), rule("b", "s2")),
			"",
		},
		{
			// A rule naming a section nobody listed. Distinct message, because the
			// fix is different: add the section, not move the rule.
			"rule in an undeclared section",
			seq(rule("a", "ghost-section")),
			"is not managed",
		},
		{
			"second section's rule strays into the first block",
			seq(section("s1"), rule("a", "s1"), rule("stray", "s2"), section("s2"), rule("b", "s2")),
			"consecutive immediately after",
		},
		{"empty", nil, "must not be empty"},
		{"duplicate id", seq(rule("a", ""), rule("a", "")), "listed more than once"},
		{
			"section rules split apart",
			seq(section("s"), rule("a", "s"), rule("top", ""), rule("b", "s")),
			"consecutive immediately after",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := pp.Validate(tc.declared)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("expected an error containing %q, got none", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestMissingFromLive(t *testing.T) {
	declared := seq(rule("a", ""), rule("ghost", ""), rule("c", ""))
	live := []pp.PolicyItem{liveRule("a", ""), liveRule("c", "")}

	if diff := cmp.Diff([]string{"ghost"}, pp.MissingFromLive(declared, live)); diff != "" {
		t.Errorf("missing ids (-want +got):\n%s", diff)
	}
}

func TestConverged(t *testing.T) {
	declared := seq(rule("a", ""), rule("b", ""))

	t.Run("already in order, unmanaged rules interleaved", func(t *testing.T) {
		// x and y are not managed. They sit between the managed ids and must not
		// affect convergence — only the relative order of a and b matters.
		live := []pp.PolicyItem{liveRule("x", ""), liveRule("a", ""), liveRule("y", ""), liveRule("b", "")}
		if !pp.Converged(declared, live) {
			t.Error("expected converged: a still precedes b")
		}
	})

	t.Run("out of order", func(t *testing.T) {
		live := []pp.PolicyItem{liveRule("b", ""), liveRule("a", "")}
		if pp.Converged(declared, live) {
			t.Error("expected not converged: b precedes a")
		}
	})

	t.Run("a managed id is gone", func(t *testing.T) {
		live := []pp.PolicyItem{liveRule("a", "")}
		if pp.Converged(declared, live) {
			t.Error("expected not converged: b is missing")
		}
	})
}

func TestComputeTopLevel(t *testing.T) {
	moves, err := pp.Compute(seq(rule("a", ""), rule("b", ""), rule("c", "")),
		[]pp.PolicyItem{liveRule("a", ""), liveRule("b", ""), liveRule("c", "")})
	if err != nil {
		t.Fatal(err)
	}

	// The first item is deliberately left alone: moving it to "top" would hoist
	// the managed block above unmanaged rules in the same container.
	want := []pp.Move{
		{Subject: pp.Ref{Type: pp.TypeRule, Id: "b"}, Target: pp.Target{Position: "after", Anchor: &pp.Ref{Type: pp.TypeRule, Id: "a"}}},
		{Subject: pp.Ref{Type: pp.TypeRule, Id: "c"}, Target: pp.Target{Position: "after", Anchor: &pp.Ref{Type: pp.TypeRule, Id: "b"}}},
	}
	if diff := cmp.Diff(want, moves); diff != "" {
		t.Errorf("moves (-want +got):\n%s", diff)
	}
	for i, m := range moves {
		if m.Target.SectionId != nil {
			t.Errorf("move %d: top-level move must send a null sectionId, got %q", i, *m.Target.SectionId)
		}
	}
}

func TestComputeSeparatesContainers(t *testing.T) {
	// A section and its two rules. The rules chain to each other inside the
	// section; the section itself chains at top level, independently.
	moves, err := pp.Compute(seq(rule("top1", ""), section("s"), rule("a", "s"), rule("b", "s")),
		[]pp.PolicyItem{liveRule("top1", ""), liveSection("s"), liveRule("a", "s"), liveRule("b", "s")})
	if err != nil {
		t.Fatal(err)
	}

	if len(moves) != 2 {
		t.Fatalf("expected 2 moves (s after top1, b after a), got %d: %+v", len(moves), moves)
	}

	// s is anchored on top1 at top level.
	if moves[0].Subject.Id != "s" || moves[0].Target.Anchor.Id != "top1" || moves[0].Target.SectionId != nil {
		t.Errorf("first move should place s after top1 at top level, got %+v", moves[0])
	}
	// b is anchored on a *inside* s — a rule never anchors across containers.
	if moves[1].Subject.Id != "b" || moves[1].Target.Anchor.Id != "a" {
		t.Errorf("second move should place b after a, got %+v", moves[1])
	}
	if moves[1].Target.SectionId == nil || *moves[1].Target.SectionId != "s" {
		t.Errorf("second move should target container s, got %+v", moves[1].Target.SectionId)
	}
}

func TestComputeRejectsOversizedBatch(t *testing.T) {
	// MaxMoves+2 items produce MaxMoves+1 moves, one past the API's atomic cap.
	declared := make([]pp.Item, 0, pp.MaxMoves+2)
	for i := 0; i < pp.MaxMoves+2; i++ {
		declared = append(declared, pp.Item{Priority: int64(i + 1), Type: pp.TypeRule, Id: string(rune('a'+i%26)) + strings.Repeat("x", i)})
	}

	_, err := pp.Compute(declared, nil)
	if err == nil {
		t.Fatal("expected an error above the move cap")
	}
	if !strings.Contains(err.Error(), "atomic") {
		t.Errorf("error should explain why the batch cannot be split: %q", err)
	}
}

// Sections in the live policy. The declared side is covered by TestValidate and
// TestComputeSeparatesContainers; this is the other half — a live list that
// contains a section header alongside its rules.
func TestSectionsInLivePolicy(t *testing.T) {
	declared := seq(section("s"), rule("a", "s"), rule("b", "s"))
	live := []pp.PolicyItem{liveSection("s"), liveRule("a", "s"), liveRule("b", "s")}

	t.Run("section header counts as a managed item", func(t *testing.T) {
		if got, want := pp.ManagedRelativeOrder(declared, live), []string{"s", "a", "b"}; !cmp.Equal(got, want) {
			t.Errorf("relative order: got %v, want %v", got, want)
		}
		if !pp.Converged(declared, live) {
			t.Error("expected converged")
		}
	})

	t.Run("a section is never treated as misplaced", func(t *testing.T) {
		// A section has no Section field of its own, so it must compare equal to
		// a declared container of "" rather than looking like it needs moving.
		moves, err := pp.Compute(declared, live)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range moves {
			if m.Subject.Id == "s" {
				t.Errorf("section s was moved although it is already in place: %+v", m)
			}
		}
	})

	t.Run("two sections, each with its own container", func(t *testing.T) {
		// Contiguity and chaining are per section: s2's rule must not anchor on
		// s1's, and neither section should be reported as needing to move.
		twoDeclared := seq(section("s1"), rule("x", "s1"), section("s2"), rule("y", "s2"))
		twoLive := []pp.PolicyItem{liveSection("s1"), liveRule("x", "s1"), liveSection("s2"), liveRule("y", "s2")}

		if !pp.Converged(twoDeclared, twoLive) {
			t.Error("expected converged: both sections and their rules are in place")
		}
		moves, err := pp.Compute(twoDeclared, twoLive)
		if err != nil {
			t.Fatal(err)
		}
		// s2 chains after s1 at top level; x and y are each first in their own
		// section and already there, so neither moves.
		if len(moves) != 1 || moves[0].Subject.Id != "s2" {
			t.Errorf("expected only s2 to chain at top level, got %+v", moves)
		}
	})

	t.Run("rules reordered inside the section", func(t *testing.T) {
		swapped := []pp.PolicyItem{liveSection("s"), liveRule("b", "s"), liveRule("a", "s")}
		if pp.Converged(declared, swapped) {
			t.Error("expected not converged: b precedes a inside the section")
		}
	})
}

// Membership is now expressed as a move rather than rejected, so these are the
// three transitions a practitioner can ask for.
func TestComputeChangesMembership(t *testing.T) {
	t.Run("rule moves into a section", func(t *testing.T) {
		// a is live at top level and declared inside s. It is the first item in
		// that container, so there is no sibling to anchor on: it goes to the top
		// of the section.
		declared := seq(section("s"), rule("a", "s"))
		live := []pp.PolicyItem{liveSection("s"), liveRule("a", "")}

		moves, err := pp.Compute(declared, live)
		if err != nil {
			t.Fatal(err)
		}
		if len(moves) != 1 {
			t.Fatalf("expected 1 move, got %d: %+v", len(moves), moves)
		}
		m := moves[0]
		if m.Subject.Id != "a" || m.Target.Position != "top" || m.Target.Anchor != nil {
			t.Errorf("expected a to go to the top of its new container with no anchor, got %+v", m)
		}
		if m.Target.SectionId == nil || *m.Target.SectionId != "s" {
			t.Errorf("move must carry the destination section, got %+v", m.Target.SectionId)
		}
	})

	t.Run("rule moves out to top level", func(t *testing.T) {
		// b is live inside s and declared at top level after a.
		declared := seq(rule("a", ""), rule("b", ""))
		live := []pp.PolicyItem{liveRule("a", ""), liveRule("b", "s")}

		moves, err := pp.Compute(declared, live)
		if err != nil {
			t.Fatal(err)
		}
		if len(moves) != 1 {
			t.Fatalf("expected 1 move, got %d: %+v", len(moves), moves)
		}
		if got := moves[0]; got.Subject.Id != "b" || got.Target.SectionId != nil {
			t.Errorf("b must move to a null container, got %+v", got)
		}
	})

	t.Run("second item into a section anchors on the first", func(t *testing.T) {
		// Both rules are live at top level and declared inside s. The batch
		// applies in order, so by the time b anchors on a, a is already in s.
		declared := seq(section("s"), rule("a", "s"), rule("b", "s"))
		live := []pp.PolicyItem{liveSection("s"), liveRule("a", ""), liveRule("b", "")}

		moves, err := pp.Compute(declared, live)
		if err != nil {
			t.Fatal(err)
		}
		if len(moves) != 2 {
			t.Fatalf("expected 2 moves, got %d: %+v", len(moves), moves)
		}
		if moves[1].Target.Anchor == nil || moves[1].Target.Anchor.Id != "a" {
			t.Errorf("b must anchor on a, got %+v", moves[1])
		}
		if moves[1].Target.SectionId == nil || *moves[1].Target.SectionId != "s" {
			t.Errorf("b must target container s, got %+v", moves[1].Target.SectionId)
		}
	})
}

// Membership alone is enough to be out of date, even when the order is right.
func TestConvergedChecksMembership(t *testing.T) {
	declared := seq(section("s"), rule("a", "s"))

	inPlace := []pp.PolicyItem{liveSection("s"), liveRule("a", "s")}
	if !pp.Converged(declared, inPlace) {
		t.Error("expected converged: a is in s and in order")
	}

	// Same relative order, wrong container.
	wrongContainer := []pp.PolicyItem{liveSection("s"), liveRule("a", "")}
	if pp.Converged(declared, wrongContainer) {
		t.Error("expected not converged: a is declared in s but lives at top level")
	}
}

// Priorities moved out of Validate and into ValidateConfig, which runs on the
// configuration at plan time. They are literals, so unlike ids they are always
// known that early.
func TestValidateSequentialPriority(t *testing.T) {
	item := func(p int64) pp.PolicyItem { return pp.PolicyItem{Type: pp.TypeRule, Position: p} }

	for _, tc := range []struct {
		name    string
		items   []pp.PolicyItem
		wantErr string
	}{
		{"1..3", []pp.PolicyItem{item(1), item(2), item(3)}, ""},
		{"any order", []pp.PolicyItem{item(3), item(1), item(2)}, ""},
		{"empty", nil, ""},
		{"duplicate", []pp.PolicyItem{item(1), item(1)}, "duplicate priority"},
		{"gap", []pp.PolicyItem{item(1), item(3)}, "between 1 and 2"},
		{"does not start at 1", []pp.PolicyItem{item(10), item(20)}, "between 1 and 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := pp.ValidateSequentialPriority(tc.items)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("expected an error containing %q, got none", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

// A rule inside a section still occupies a priority in the one flat list the
// API numbers. Counting only the top level made the total too small and
// rejected the highest priorities as out of range.
func TestCombineRulesAndSectionsCountsNestedRules(t *testing.T) {
	prio := func(i int64) types.Int64 { return types.Int64Value(i) }

	got := pp.CombineRulesAndSections(
		[]pp.RuleModel{{Priority: prio(1)}, {Priority: prio(6)}},
		[]pp.SectionModel{
			{Priority: prio(2), Rule: []pp.RuleModel{{Priority: prio(3)}}},
			{Priority: prio(4), Rule: []pp.RuleModel{{Priority: prio(5)}}},
		},
	)
	if len(got) != 6 {
		t.Fatalf("expected 6 items (2 rules + 2 sections + 2 nested), got %d", len(got))
	}
	if err := pp.ValidateSequentialPriority(got); err != nil {
		t.Errorf("a valid 1..6 layout was rejected: %v", err)
	}
}
