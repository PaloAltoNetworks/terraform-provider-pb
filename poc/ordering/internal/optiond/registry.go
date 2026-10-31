// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"sort"
	"sync"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// The checks that span resources, made while the plan runs.
//
// Every resource is planned on its own, but all of them by the same provider
// process, so each records what it saw here. In the apply step Terraform plans
// again only the resources that change, in a fresh process, so the record can
// be missing entries. Every check below therefore fails only on two entries
// that contradict each other, never on an entry being absent: a missing entry
// can hide a problem, never invent one (the reasoning of docs/option-b.md).
//
// The pairs are checked whichever side records second:
//   - a container about to delete an item (doomed), and a resource of this
//     configuration that is that item (managed);
//   - the policy's list of sections, and a section resource it does not list;
//   - two policy resources for one policy;
//   - two containers listing one item (claims).
//
// Keyed by the provider's client, so two provider instances never mix.

// Management is the provider's `management` setting: which of the two ways of
// managing a policy this configuration uses.
const (
	ManagePolicy   = "policy"
	ManageSections = "sections"
)

type claimant struct{ key, display string }

type registry struct {
	mu   sync.Mutex
	mode string
	// item id -> the container listing it
	claims map[string]claimant
	// item id -> the rule or section resource that is it
	managed map[string]string
	// item id -> the container about to delete it
	doomed map[string]string
	// policy -> its policy resource
	policies map[string]claimant
	// policy -> names of the sections its policy resource lists
	listedSections map[string]map[string]bool
	// policy -> section name -> that section resource
	sections map[string]map[string]string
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
		r = &registry{
			mode:           ManagePolicy,
			claims:         map[string]claimant{},
			managed:        map[string]string{},
			doomed:         map[string]string{},
			policies:       map[string]claimant{},
			listedSections: map[string]map[string]bool{},
			sections:       map[string]map[string]string{},
		}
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

// markManaged records that a resource of this configuration is item id, and
// returns the container about to delete it, if any.
func (r *registry) markManaged(id, display string) (doomedBy string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.managed[id] = display
	return r.doomed[id]
}

// markDoomed records that a container is about to delete item id, and returns
// the resource that is that item, if any.
func (r *registry) markDoomed(id, display string) (managedBy string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.managed[id]; ok {
		return m
	}
	r.doomed[id] = display
	return ""
}

// claim records ids as listed by owner, replacing owner's previous claims, and
// returns every id another owner already lists, mapped to that owner.
func (r *registry) claim(owner claimant, ids map[string]bool) map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, o := range r.claims {
		if o.key == owner.key {
			delete(r.claims, id)
		}
	}
	conflicts := map[string]string{}
	for id := range ids {
		if other, ok := r.claims[id]; ok && other.key != owner.key {
			conflicts[id] = other.display
			continue
		}
		r.claims[id] = owner
	}
	return conflicts
}

// claimedByOther is the container other than owner that lists id, if any.
func (r *registry) claimedByOther(id, ownerKey string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if o, ok := r.claims[id]; ok && o.key != ownerKey {
		return o.display
	}
	return ""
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

// listSections records the sections a policy resource lists, by name, and
// returns every section resource of that policy it leaves out.
func (r *registry) listSections(policy string, names map[string]bool) (missing []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.listedSections[policy] = names
	for name, display := range r.sections[policy] {
		if !names[name] {
			missing = append(missing, display)
		}
	}
	sort.Strings(missing)
	return missing
}

// registerSection records a section resource by name, and returns the policy
// resource's display when that policy resource does not list it.
func (r *registry) registerSection(policy, name, display string) (notListedBy string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sections[policy] == nil {
		r.sections[policy] = map[string]string{}
	}
	r.sections[policy][name] = display
	if listed, ok := r.listedSections[policy]; ok && !listed[name] {
		return r.policies[policy].display
	}
	return ""
}
