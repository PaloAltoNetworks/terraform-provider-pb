// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionc

import (
	"fmt"
	"sync"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// The plan-time tie check between items of this configuration.
//
// Every rule and section records its planned position here as it plans. Two
// items planning the same position in the same container is a tie, and
// whichever plans second fails. It compares planned positions, not live ones,
// so a swap (a: 10 -> 20, b: 20 -> 10) is not a tie.
//
// It only ever acts on what it sees: two planned positions that collide. In
// the apply step Terraform re-plans only the resources that change, in a fresh
// process, so this record can be missing entries there; a missing entry can
// only hide a tie, never invent one. A tie it misses, or one with an item made
// outside Terraform, is rejected by the server at apply.

type slot struct{ policy, container string }

type positions struct {
	mu sync.Mutex
	// slot -> position -> owner key; and owner key -> where it is, so a
	// re-plan of the same item replaces its previous entry.
	taken map[slot]map[int64]owner
	where map[string]placed
}

type owner struct{ key, display string }

type placed struct {
	at  slot
	pos int64
}

var (
	positionsMu sync.Mutex
	byClient    = map[*mockapi.Client]*positions{}
)

func positionsFor(c *mockapi.Client) *positions {
	positionsMu.Lock()
	defer positionsMu.Unlock()
	p := byClient[c]
	if p == nil {
		p = &positions{taken: map[slot]map[int64]owner{}, where: map[string]placed{}}
		byClient[c] = p
	}
	return p
}

// claim records that key plans position pos in container ("" for the top
// level) and returns the item already planned there, if any.
func (p *positions) claim(policy, container string, pos int64, key, display string) (other string, tie bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if prev, ok := p.where[key]; ok {
		if p.taken[prev.at][prev.pos].key == key {
			delete(p.taken[prev.at], prev.pos)
		}
	}
	s := slot{policy, container}
	if p.taken[s] == nil {
		p.taken[s] = map[int64]owner{}
	}
	if o, ok := p.taken[s][pos]; ok && o.key != key {
		return o.display, true
	}
	p.taken[s][pos] = owner{key, display}
	p.where[key] = placed{s, pos}
	return "", false
}

func containerName(container string) string {
	if container == "" {
		return "the top level"
	}
	return "section " + container
}

func tieError(pos int64, container, display, other string) string {
	return fmt.Sprintf("%s plans position %d in %s, which %s also plans. Positions must be unique within their container.",
		display, pos, containerName(container), other)
}
