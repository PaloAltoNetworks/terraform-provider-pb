// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

// pairSent matches a response list against the request list that produced it, so
// a conversion can recover per-element fields the response does not echo. It
// returns one entry per got element: the sent element it corresponds to, or nil
// when no correspondence can be established.
//
// Why this exists: the API accepts fields it does not return. saas.specific.urls
// takes {url, strict_mode} objects and reads back as bare url strings, so
// strict_mode survives only if the conversion can find what was sent for that
// element. Without a pairing, strict_mode resolves to false in the plan and null
// in state, and every apply fails with "inconsistent result after apply".
//
// Identity first, position second:
//
//  1. With an id function, match by identity. Each sent element is consumed at
//     most once, so a list holding the same identity twice pairs one-to-one
//     rather than pointing both at the first match.
//  2. Whatever is left over is paired in relative order, but only when the same
//     number of sent and got elements remain unmatched. This is what recovers a
//     pairing the server broke by rewriting an element: saas urls come back
//     lowercased and suffixed with "/*", so the identity misses while the order
//     holds.
//  3. Anything still unmatched stays nil, which is the same as having no sent
//     side at all. Better to lose an unechoed field than to attach a value to
//     the wrong element.
//
// Pass a nil id for lists with no natural identity; pairing is then purely
// positional, and the counts-equal guard still applies.
//
// sent is nil on a data source read and on import, where there is no request to
// pair against. Every entry is nil then, which is correct: whatever the API
// omits is genuinely absent rather than merely unechoed.
func pairSent[T any](sent, got []T, id func(*T) string) []*T {
	paired := make([]*T, len(got))
	if len(sent) == 0 || len(got) == 0 {
		return paired
	}

	used := make([]bool, len(sent))

	if id != nil {
		// A map would need the sent index to mark consumption anyway, and these
		// lists are short enough that the scan costs less than building one.
		for i := range got {
			key := id(&got[i])
			for j := range sent {
				if used[j] || id(&sent[j]) != key {
					continue
				}
				paired[i] = &sent[j]
				used[j] = true
				break
			}
		}
	}

	var unmatchedGot []int
	for i := range got {
		if paired[i] == nil {
			unmatchedGot = append(unmatchedGot, i)
		}
	}
	var unmatchedSent []int
	for j := range sent {
		if !used[j] {
			unmatchedSent = append(unmatchedSent, j)
		}
	}
	if len(unmatchedGot) != len(unmatchedSent) {
		return paired
	}
	for n, i := range unmatchedGot {
		paired[i] = &sent[unmatchedSent[n]]
	}
	return paired
}
