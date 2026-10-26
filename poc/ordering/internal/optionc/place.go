// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionc

import (
	"errors"
	"fmt"
	"time"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/policytree"
	"example.com/terraform-provider-orderpoc/internal/writeretry"
)

// Placing an item at its position, with park-and-retry.
//
// The server rejects two items with one position in one container. Terraform
// applies independent resources in parallel, so a swap (a: 10 -> 20 while
// b: 20 -> 10) would fail both ways: each target is still held by the other.
// So on a tie the item parks itself after the last position of its target
// container, which frees its old position for whoever is moving into it, then
// retries until the holder has moved away.
//
// The cost: a parked item is briefly evaluated last in its container. A
// genuine tie (a holder that never moves, e.g. an item made outside Terraform)
// fails after the retries run out, with the item left parked.

const (
	placeAttempts = 15
	placeFirst    = 20 * time.Millisecond
	placeMax      = 300 * time.Millisecond
)

// placeWithParking runs set (put the item at its target) until it succeeds.
// On a tie it calls park once, with a free position at the end of the target
// container, and keeps retrying set.
func placeWithParking(c *mockapi.Client, policy, container string, pos int64, set func() error, park func(temp int64) error) error {
	parked := false
	delay := placeFirst
	for attempt := 1; ; attempt++ {
		err := writeretry.Do(set)
		if !errors.Is(err, mockapi.ErrPositionTaken) {
			return err
		}
		if attempt == placeAttempts {
			holder, _ := c.PositionTakenBy(policy, container, pos, "")
			return fmt.Errorf("position %d in %s is still held by %q (%s) after %d attempts: it is a tie with an item that is not moving, "+
				"for example one made outside Terraform. Choose a free position", pos, containerName(container), holder.Name, holder.ID, placeAttempts)
		}
		if !parked {
			temp, err := freePosition(c, policy, container)
			if err != nil {
				return err
			}
			if err := writeretry.Do(func() error { return park(temp) }); err != nil && !errors.Is(err, mockapi.ErrPositionTaken) {
				return err
			}
			parked = true
		}
		time.Sleep(delay)
		delay = min(delay*2, placeMax)
	}
}

// freePosition is a position after every item in the container, for parking.
func freePosition(c *mockapi.Client, policy, container string) (int64, error) {
	layout, err := policytree.ReadLayout(c, policy)
	if err != nil {
		return 0, err
	}
	var highest int64
	bump := func(p *int64) {
		if p != nil && *p > highest {
			highest = *p
		}
	}
	for _, it := range layout.Items {
		if container == "" {
			if it.Section != nil {
				bump(it.Section.Position)
			} else {
				bump(it.Rule.Position)
			}
			continue
		}
		if it.Section != nil && it.Section.ID == container {
			for _, r := range it.Section.Rules {
				bump(r.Position)
			}
		}
	}
	return highest + 1000, nil
}

func placeRule(c *mockapi.Client, policy, id, section string, pos int64) error {
	return placeWithParking(c, policy, section, pos,
		func() error { _, err := c.PlaceRule(policy, id, section, pos); return err },
		func(temp int64) error { _, err := c.PlaceRule(policy, id, section, temp); return err })
}

func placeSection(c *mockapi.Client, policy, id string, pos int64) error {
	return placeWithParking(c, policy, "", pos,
		func() error { _, err := c.PlaceSection(policy, id, pos); return err },
		func(temp int64) error { _, err := c.PlaceSection(policy, id, temp); return err })
}
