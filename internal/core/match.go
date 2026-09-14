// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// MatchSent pairs a response list against the request list that produced it, so
// a conversion can recover per-element fields the response does not echo. It
// returns one entry per got element: the sent element it corresponds to, or nil
// where no correspondence can be established.
//
// Why this exists: the API accepts fields it does not return. A list of
// {url, strict_mode} objects can read back as bare url strings, so strict_mode
// survives only if the conversion can find what was sent for that element.
// Without a pairing it resolves to false in the plan and null in state, and
// every apply fails with "inconsistent result after apply".
//
// Identity first, position second:
//
//  1. With an id function, match by identity. Each sent element is consumed at
//     most once, so a list holding the same identity twice pairs one-to-one
//     rather than pointing both at the first match.
//  2. Whatever is left over is paired in relative order, but only when the same
//     number of sent and got elements remain unmatched. This recovers a pairing
//     the server broke by rewriting an element — urls come back lowercased and
//     suffixed, so identity misses while order holds.
//  3. Anything still unmatched stays nil, which is the same as having no sent
//     side at all. Losing an unechoed field beats attaching a value to the wrong
//     element.
//
// Pass a nil id for lists with no natural identity; pairing is then purely
// positional, and the counts-equal guard still applies.
//
// sent is nil on a data source read and on import, where there is no request to
// pair against. Every entry is nil then, which is correct: whatever the API
// omits is genuinely absent rather than merely unechoed.
func MatchSent[T any](sent, got []T, id func(*T) string) []*T {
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

// PreserveOrder keeps the planned list when the response holds the same members
// in a different order.
//
// A Terraform list is ordered and the API's is not: membership written as
// ["b", "a"] reads back as ["a", "b"]. Writing the response order straight to
// state fails the apply with "inconsistent result after apply", and on a plain
// read it is a diff that never converges.
//
// The substitution is all-or-nothing, deliberately. Reordering the response to
// follow the plan where the two overlap would also blur which members actually
// changed; when membership genuinely differs, the API's answer is reported as
// it came.
//
// planned is null on a data source read and on import, where there is no
// request to compare against. The response is then used as-is, which is right:
// there is no configured order to preserve.
func PreserveOrder(ctx context.Context, planned types.List, got []string, diags *diag.Diagnostics) types.List {
	if planned.IsNull() || planned.IsUnknown() {
		return StringList(got)
	}
	var want []string
	diags.Append(planned.ElementsAs(ctx, &want, false)...)
	if diags.HasError() || !sameSet(want, got) {
		return StringList(got)
	}
	return planned
}

// sameSet reports whether a and b hold the same members with the same
// multiplicities, in any order.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, v := range a {
		seen[v]++
	}
	for _, v := range b {
		seen[v]--
		if seen[v] < 0 {
			return false
		}
	}
	return true
}
