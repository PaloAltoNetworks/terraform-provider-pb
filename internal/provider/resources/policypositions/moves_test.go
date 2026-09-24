// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	pp "github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/policypositions"
)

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
		{"top level", []pp.Item{rule("a", ""), rule("b", "")}, ""},
		{"section then its rules", []pp.Item{section("s"), rule("a", "s"), rule("b", "s")}, ""},
		{
			// Two sections, each with its own block. Contiguity is per section, so
			// one section's rules ending is not what closes the other's.
			"two sections back to back",
			[]pp.Item{section("s1"), rule("a", "s1"), section("s2"), rule("b", "s2")},
			"",
		},
		{
			// A rule naming a section nobody listed. Distinct message, because the
			// fix is different: add the section, not move the rule.
			"rule in an undeclared section",
			[]pp.Item{rule("a", "ghost-section")},
			"not listed in positions",
		},
		{
			"second section's rule strays into the first block",
			[]pp.Item{section("s1"), rule("a", "s1"), rule("stray", "s2"), section("s2"), rule("b", "s2")},
			"unbroken block",
		},
		{"empty", nil, "must not be empty"},
		{"duplicate", []pp.Item{rule("a", ""), rule("a", "")}, "listed more than once"},
		{"bad type", []pp.Item{{Type: "Widget", Id: "a"}}, "expected"},
		{
			"section with a section_id",
			[]pp.Item{{Type: pp.TypeSection, Id: "s", SectionId: "other"}},
			"always top level",
		},
		{
			"section rules split apart",
			[]pp.Item{section("s"), rule("a", "s"), rule("top", ""), rule("b", "s")},
			"unbroken block",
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
	declared := []pp.Item{rule("a", ""), rule("ghost", ""), rule("c", "")}
	live := []pp.PolicyItem{liveRule("a", ""), liveRule("c", "")}

	if diff := cmp.Diff([]string{"ghost"}, pp.MissingFromLive(declared, live)); diff != "" {
		t.Errorf("missing ids (-want +got):\n%s", diff)
	}
}

func TestMembershipMismatches(t *testing.T) {
	// b is declared at top level but lives in section s.
	declared := []pp.Item{rule("a", "s"), rule("b", "")}
	live := []pp.PolicyItem{liveRule("a", "s"), liveRule("b", "s")}

	got := pp.MembershipMismatches(declared, live)
	if len(got) != 1 || !strings.Contains(got[0], "b:") {
		t.Fatalf("expected one mismatch naming b, got %v", got)
	}
	if !strings.Contains(got[0], "top level") {
		t.Errorf("mismatch should say the declared side is top level: %q", got[0])
	}
}

func TestConverged(t *testing.T) {
	declared := []pp.Item{rule("a", ""), rule("b", "")}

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
	moves, err := pp.Compute([]pp.Item{rule("a", ""), rule("b", ""), rule("c", "")})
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
	moves, err := pp.Compute([]pp.Item{rule("top1", ""), section("s"), rule("a", "s"), rule("b", "s")})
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
		declared = append(declared, rule(string(rune('a'+i%26))+strings.Repeat("x", i), ""))
	}

	_, err := pp.Compute(declared)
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
	declared := []pp.Item{section("s"), rule("a", "s"), rule("b", "s")}
	live := []pp.PolicyItem{liveSection("s"), liveRule("a", "s"), liveRule("b", "s")}

	t.Run("section header counts as a managed item", func(t *testing.T) {
		if got, want := pp.ManagedRelativeOrder(declared, live), []string{"s", "a", "b"}; !cmp.Equal(got, want) {
			t.Errorf("relative order: got %v, want %v", got, want)
		}
		if !pp.Converged(declared, live) {
			t.Error("expected converged")
		}
	})

	t.Run("a section is never a membership mismatch", func(t *testing.T) {
		// A section has no Section field of its own, so comparing it against a
		// declared section_id of "" must not report it as misplaced.
		if got := pp.MembershipMismatches(declared, live); len(got) > 0 {
			t.Errorf("expected no mismatches, got %v", got)
		}
	})

	t.Run("rules reordered inside the section", func(t *testing.T) {
		swapped := []pp.PolicyItem{liveSection("s"), liveRule("b", "s"), liveRule("a", "s")}
		if pp.Converged(declared, swapped) {
			t.Error("expected not converged: b precedes a inside the section")
		}
	})
}
