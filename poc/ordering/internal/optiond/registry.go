// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"sync"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// What the resources need to know about each other while the plan runs.
//
// Every resource is planned on its own, but all of them by the same provider
// process, so the one check that spans resources, two policy resources for one
// policy, records what it saw here. In the apply step Terraform plans again only
// the resources that change, in a fresh process, so the record can be missing
// entries. The check therefore fails only on two entries that contradict each
// other, never on an entry being absent: a missing entry can hide a problem,
// never invent one (the reasoning of docs/option-b.md).
//
// Keyed by the provider's client, so two provider instances never mix.

// Management is the provider's `management` setting: which of the two ways of
// managing a policy this configuration uses. It reaches every provider process,
// which is why the rules that depend on it, a section resource only with
// "sections" and a policy resource only with "policy", can be errors.
const (
	ManagePolicy   = "policy"
	ManageSections = "sections"
)

type claimant struct{ key, display string }

type registry struct {
	mu       sync.Mutex
	mode     string
	policies map[string]claimant // policy -> its policy resource
}

var (
	registriesMu sync.Mutex
	registries   = map[*mockapi.Client]*registry{}
)

func regFor(c *mockapi.Client) *registry {
	registriesMu.Lock()
	defer registriesMu.Unlock()
	r := registries[c]
	if r == nil {
		r = &registry{mode: ManagePolicy, policies: map[string]claimant{}}
		registries[c] = r
	}
	return r
}

// SetManagement records the provider's management setting for the resources
// of this client. Called from the provider's Configure, which every provider
// process runs, so the setting is never missing the way plan entries can be.
func SetManagement(c *mockapi.Client, mode string) {
	r := regFor(c)
	r.mu.Lock()
	defer r.mu.Unlock()
	if mode != "" {
		r.mode = mode
	}
}

func (r *registry) management() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mode
}

// registerPolicy records the policy resource of a policy and returns the
// other one, if two resources claim it. owner.key tells a re-plan of the same
// resource from a second resource.
func (r *registry) registerPolicy(policy string, owner claimant) (other string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if o, ok := r.policies[policy]; ok && o.key != owner.key {
		return o.display
	}
	r.policies[policy] = owner
	return ""
}
