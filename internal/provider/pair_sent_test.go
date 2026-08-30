// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"
)

type pairURL struct {
	url    string
	strict bool
}

func pairURLID(u *pairURL) string { return u.url }

// names describes the expected result as one entry per got element: the url of
// the sent element it paired with, or "" for nil. Comparing urls rather than
// pointers keeps the failure message readable.
func pairedURLs(t *testing.T, sent, got []pairURL, id func(*pairURL) string) []string {
	t.Helper()
	paired := pairSent(sent, got, id)
	if len(paired) != len(got) {
		t.Fatalf("pairSent returned %d entries for %d got elements", len(paired), len(got))
	}
	out := make([]string, len(paired))
	for i, p := range paired {
		if p != nil {
			out[i] = p.url
		}
	}
	return out
}

func assertPaired(t *testing.T, name string, want, have []string) {
	t.Helper()
	if len(want) != len(have) {
		t.Fatalf("%s: want %d entries, have %d (%v)", name, len(want), len(have), have)
	}
	for i := range want {
		if want[i] != have[i] {
			t.Errorf("%s: entry %d: want %q, have %q (full: %v)", name, i, want[i], have[i], have)
		}
	}
}

func TestPairSent(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		sent []pairURL
		got  []pairURL
		id   func(*pairURL) string
		want []string
	}{
		"identity matches every element": {
			sent: []pairURL{{url: "a"}, {url: "b"}},
			got:  []pairURL{{url: "a"}, {url: "b"}},
			id:   pairURLID,
			want: []string{"a", "b"},
		},
		// The server may return the same elements in a different order. Identity
		// is what recovers the pairing; position would get it backwards.
		"identity matches out of order": {
			sent: []pairURL{{url: "a"}, {url: "b"}},
			got:  []pairURL{{url: "b"}, {url: "a"}},
			id:   pairURLID,
			want: []string{"b", "a"},
		},
		// The saas urls case: the server rewrites what it stores, so no identity
		// matches, but the order survives.
		"all rewritten, order holds": {
			sent: []pairURL{{url: "https://a.example.com"}, {url: "https://b.example.com"}},
			got:  []pairURL{{url: "https://a.example.com/*"}, {url: "https://b.example.com/*"}},
			id:   pairURLID,
			want: []string{"https://a.example.com", "https://b.example.com"},
		},
		// A strict url comes back verbatim while its neighbour is rewritten, so
		// one pairs by identity and the leftover pairs by order.
		"some rewritten, some not": {
			sent: []pairURL{{url: "https://a.example.com"}, {url: "https://b.example.com", strict: true}},
			got:  []pairURL{{url: "https://a.example.com/*"}, {url: "https://b.example.com"}},
			id:   pairURLID,
			want: []string{"https://a.example.com", "https://b.example.com"},
		},
		// Order-based pairing must respect what identity already claimed: "b" is
		// taken, so the rewritten "a" pairs with the remaining "a", not with "b".
		"leftovers skip elements identity consumed": {
			sent: []pairURL{{url: "a"}, {url: "b"}},
			got:  []pairURL{{url: "b"}, {url: "a-rewritten"}},
			id:   pairURLID,
			want: []string{"b", "a"},
		},
		// A duplicated identity must pair one-to-one rather than pointing both
		// got elements at the first sent match.
		"duplicate identities consume one each": {
			sent: []pairURL{{url: "a", strict: true}, {url: "a"}},
			got:  []pairURL{{url: "a"}, {url: "a"}},
			id:   pairURLID,
			want: []string{"a", "a"},
		},
		// No natural identity: pair positionally.
		"nil id pairs by position": {
			sent: []pairURL{{url: "a"}, {url: "b"}},
			got:  []pairURL{{url: "x"}, {url: "y"}},
			id:   nil,
			want: []string{"a", "b"},
		},
		// Counts differ, so relative order proves nothing. Returning nil loses an
		// unechoed field, which beats attaching it to the wrong element.
		"server dropped an element": {
			sent: []pairURL{{url: "a"}, {url: "b"}, {url: "c"}},
			got:  []pairURL{{url: "a-rewritten"}, {url: "b-rewritten"}},
			id:   pairURLID,
			want: []string{"", ""},
		},
		"server added an element": {
			sent: []pairURL{{url: "a"}},
			got:  []pairURL{{url: "a-rewritten"}, {url: "b-rewritten"}},
			id:   pairURLID,
			want: []string{"", ""},
		},
		// A count mismatch overall still pairs by identity where it can; only the
		// leftovers are abandoned.
		"count mismatch keeps identity matches": {
			sent: []pairURL{{url: "a"}, {url: "b"}, {url: "c"}},
			got:  []pairURL{{url: "a"}, {url: "z-rewritten"}},
			id:   pairURLID,
			want: []string{"a", ""},
		},
		// A data source read and an import have no request to pair against.
		"no sent side": {
			sent: nil,
			got:  []pairURL{{url: "a"}},
			id:   pairURLID,
			want: []string{""},
		},
		"empty got": {
			sent: []pairURL{{url: "a"}},
			got:  nil,
			id:   pairURLID,
			want: []string{},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertPaired(t, name, test.want, pairedURLs(t, test.sent, test.got, test.id))
		})
	}
}

// The pointers must address the caller's slice so a conversion can read fields
// off them, not copies made during pairing.
func TestPairSentReturnsPointersIntoSent(t *testing.T) {
	t.Parallel()

	sent := []pairURL{{url: "a", strict: true}}
	got := []pairURL{{url: "a"}}

	paired := pairSent(sent, got, pairURLID)
	if paired[0] != &sent[0] {
		t.Fatalf("want a pointer into sent, got %p (sent[0] is %p)", paired[0], &sent[0])
	}
	if !paired[0].strict {
		t.Error("want the unechoed strict flag to be readable through the pairing")
	}
}
