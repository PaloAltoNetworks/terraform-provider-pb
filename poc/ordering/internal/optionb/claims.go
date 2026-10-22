// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionb

import (
	"sync"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// An experiment: a plan-time check that no rule is listed by two containers.
//
// Each container (a section, or the top level) is its own resource and is
// planned on its own, so none of them can see what the others list. All of
// them are planned by the same provider process, though, so each records the
// rule ids it lists here and the second claimer of an id fails the plan.
//
// Limits, recorded in docs/option-b.md:
//   - It only sees containers planned by this process, i.e. in the same
//     configuration and the same run. -target can hide a conflict.
//   - Ids unknown at plan (rules created in the same apply) cannot be claimed;
//     the apply-time check in verifyPlaced covers those.
//
// The registry is keyed by the provider's client, so two provider instances
// (e.g. aliases on different data files) never see each other's claims.

var (
	claimsMu sync.Mutex
	claims   = map[*mockapi.Client]map[string]claimant{} // rule id -> owner
)

// claim records ids as listed by owner, replacing owner's previous claims,
// and returns every id another owner already holds, mapped to that owner.
// Re-claiming the same ids as the same owner, as Terraform's re-plan during
// apply does, is never a conflict. owner is a stable key; display is what an
// error shows.
func claim(c *mockapi.Client, owner, display string, ids []string) map[string]string {
	claimsMu.Lock()
	defer claimsMu.Unlock()
	m := claims[c]
	if m == nil {
		m = map[string]claimant{}
		claims[c] = m
	}
	for id, o := range m {
		if o.key == owner {
			delete(m, id)
		}
	}
	conflicts := map[string]string{}
	for _, id := range ids {
		if other, ok := m[id]; ok && other.key != owner {
			conflicts[id] = other.display
			continue
		}
		m[id] = claimant{key: owner, display: display}
	}
	return conflicts
}

type claimant struct{ key, display string }
