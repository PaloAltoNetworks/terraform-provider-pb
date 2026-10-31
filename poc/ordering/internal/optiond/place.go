// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"errors"
	"fmt"
	"time"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
	"example.com/terraform-provider-orderpoc/internal/writeretry"
)

// Placing a container's items at their positions.
//
// The server rejects two items with one position in one container. A
// container places all its items itself, one after the other, so a swap
// (a: 10 -> 20, b: 20 -> 10) would block on its first move. Each item that
// hits a tie is therefore parked after the last position of the container,
// which frees its old spot, and placement runs again until every item is in
// place. A rotation works the same way.
//
// An item this container does not list can also hold a target:
//   - one another container is taking away in this apply: the wait covers it;
//   - one this container stopped listing (dropped), that no other container
//     takes, or that a container applying later takes (the policy applies
//     after its sections): after a short wait it is parked at the end of this
//     container, which is where a dropped item would stay anyway;
//   - anything else, e.g. a rule made in the UI since the plan: placement
//     gives up naming it.
//
// The parking idea and its timings come from option C (internal/optionc).

const (
	placeAttempts   = 15
	parkDroppedFrom = 5
	placeFirst      = 20 * time.Millisecond
	placeMax        = 300 * time.Millisecond
)

// want is one item a container lists, where the configuration puts it.
type want struct {
	id, name, kind string
	pos            int64
}

func wantsOf(items []element) []want {
	out := make([]want, 0, len(items))
	for _, e := range items {
		out = append(out, want{id: e.id, name: e.name, kind: e.kind, pos: e.pos})
	}
	return out
}

func place(c *mockapi.Client, policy, container string, w want, pos int64) error {
	if w.kind == kindSection {
		_, err := c.PlaceSection(policy, w.id, pos)
		return err
	}
	_, err := c.PlaceRule(policy, w.id, container, pos)
	return err
}

// placeAll puts every item of wants at its position in container ("" for the
// top level). dropped is what this container listed before and lists no
// longer.
func placeAll(c *mockapi.Client, policy, container string, wants []want, dropped map[string]bool) error {
	layout, err := policytree.ReadLayout(c, policy)
	if err != nil {
		return err
	}
	at := map[string]int64{}
	for _, m := range containerOf(layout, container) {
		at[m.id] = m.pos
	}
	var pending []want
	for _, w := range wants {
		if p, ok := at[w.id]; !ok || p != w.pos {
			pending = append(pending, w)
		}
	}

	parked := map[string]bool{}
	delay := placeFirst
	for attempt := 1; len(pending) > 0; {
		var blocked []want
		progress := false
		for _, w := range pending {
			err := writeretry.Do(func() error { return place(c, policy, container, w, w.pos) })
			switch {
			case err == nil:
				progress = true
			case errors.Is(err, mockapi.ErrPositionTaken):
				blocked = append(blocked, w)
			default:
				return fmt.Errorf("placing %s %q: %w", w.kind, w.name, err)
			}
		}
		pending = blocked
		if len(pending) == 0 || progress {
			continue
		}
		// Nothing moved: park every blocked item once, freeing its old spot
		// for whichever item is moving into it.
		parkedNow := false
		for _, w := range pending {
			if parked[w.id] {
				continue
			}
			if err := park(c, policy, container, func(temp int64) error { return place(c, policy, container, w, temp) }); err != nil {
				return err
			}
			parked[w.id], parkedNow = true, true
		}
		if parkedNow {
			continue
		}
		if attempt >= parkDroppedFrom {
			if err := parkDroppedHolders(c, policy, container, pending, dropped); err != nil {
				return err
			}
		}
		if attempt == placeAttempts {
			return stillHeld(c, policy, container, pending[0])
		}
		attempt++
		time.Sleep(delay)
		delay = min(delay*2, placeMax)
	}
	return nil
}

// parkDroppedHolders parks every item this container dropped that still holds
// a position it needs.
func parkDroppedHolders(c *mockapi.Client, policy, container string, pending []want, dropped map[string]bool) error {
	for _, w := range pending {
		h, err := c.PositionTakenBy(policy, container, w.pos, w.id)
		if err != nil {
			return err
		}
		if h.ID == "" || !dropped[h.ID] {
			continue
		}
		holder := want{id: h.ID, name: h.Name, kind: kindRule}
		if h.Type == mockapi.TypeSection {
			holder.kind = kindSection
		}
		if err := park(c, policy, container, func(temp int64) error { return place(c, policy, container, holder, temp) }); err != nil {
			return err
		}
	}
	return nil
}

// park moves an item to a free position at the end of the container, or
// creates one there. Another resource can do the same at the same moment and
// take that position first, so it retries with a fresh one.
func park(c *mockapi.Client, policy, container string, set func(temp int64) error) error {
	for range placeAttempts {
		temp, err := freePosition(c, policy, container)
		if err != nil {
			return err
		}
		err = writeretry.Do(func() error { return set(temp) })
		if !errors.Is(err, mockapi.ErrPositionTaken) {
			return err
		}
	}
	return fmt.Errorf("found no free position at the end of %s after %d attempts", containerName(container), placeAttempts)
}

func stillHeld(c *mockapi.Client, policy, container string, w want) error {
	h, _ := c.PositionTakenBy(policy, container, w.pos, w.id)
	return fmt.Errorf("position %d in %s, wanted by %s %q, is still held by %q (%s) after %d attempts: it is an item "+
		"this configuration does not move, for example one made since the plan. Choose a free position",
		w.pos, containerName(container), w.kind, w.name, h.Name, h.ID, placeAttempts)
}

// freePosition is a position after every item in the container, for parking.
func freePosition(c *mockapi.Client, policy, container string) (int64, error) {
	layout, err := policytree.ReadLayout(c, policy)
	if err != nil {
		return 0, err
	}
	var highest int64
	for _, m := range containerOf(layout, container) {
		highest = max(highest, m.pos)
	}
	return highest + 1000, nil
}

func containerName(container string) string {
	if container == "" {
		return "the top level"
	}
	return "section " + container
}

// verifyPlaced checks, after placement, that every listed item sits in the
// container at its position. An item another container took in the same
// apply fails here.
func verifyPlaced(c *mockapi.Client, policy, container string, wants []want, display string) error {
	layout, err := policytree.ReadLayout(c, policy)
	if err != nil {
		return err
	}
	at := map[string]int64{}
	for _, m := range containerOf(layout, container) {
		at[m.id] = m.pos
	}
	for _, w := range wants {
		p, ok := at[w.id]
		switch {
		case !ok:
			return fmt.Errorf("%s lists %s %q (%s), but it is not in %s after placing: is it listed by another container too?",
				display, w.kind, w.name, w.id, containerName(container))
		case p != w.pos:
			return fmt.Errorf("%s puts %s %q at position %d, but it is at %d after placing", display, w.kind, w.name, w.pos, p)
		}
	}
	return nil
}

// deleteStrays deletes the strays of one kind that are still in the container,
// including rules inside a stray section. The policy deletes stray rules
// before placing, and stray sections after: placing first moves any rule it
// lists out of a stray section, so the section is empty by then.
func deleteStrays(c *mockapi.Client, policy, container string, gone map[string]string, kind string) error {
	if len(gone) == 0 {
		return nil
	}
	layout, err := policytree.ReadLayout(c, policy)
	if err != nil {
		return err
	}
	live := map[string]string{}
	for _, m := range containerOf(layout, container) {
		live[m.id] = m.kind
		if m.kind == kindSection {
			for _, r := range sectionRules(layout, m.id) {
				live[r.ID] = kindRule
			}
		}
	}
	for _, id := range sortedKeys(gone) {
		if live[id] != kind {
			continue
		}
		err := writeretry.Do(func() error {
			if kind == kindSection {
				return c.DeleteSection(policy, id)
			}
			return c.DeleteRule(policy, id)
		})
		if err != nil && !errors.Is(err, mockapi.ErrNotFound) {
			return fmt.Errorf("deleting %s (%s): %w", gone[id], id, err)
		}
	}
	return nil
}
