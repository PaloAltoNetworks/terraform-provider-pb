// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// name is the only settable attribute: id and priority are server-owned, and
// positioning is ignored in generator_config.yml.
func BodyFromPlan(_ context.Context, plan Model, _ *diag.Diagnostics) Body {
	return Body{Name: plan.Name.ValueString()}
}

// PositionsFromPlan orders the section's rules as items lists them. A live rule
// that the last apply listed and items no longer does is kept, last, for
// whichever resource now lists it to move it out; the section PUT rejects a body
// that leaves out a rule still in the section. Any other unlisted rule is out-of-band.
func PositionsFromPlan(items []ItemModel, listedBefore []string, live []PolicyItem) (PositionsBody, []PolicyItem) {
	declared := map[string]bool{}
	body := PositionsBody{Positions: []string{}}
	for _, it := range items {
		declared[it.Id.ValueString()] = true
		body.Positions = append(body.Positions, it.Id.ValueString())
	}

	wasListed := map[string]bool{}
	for _, id := range listedBefore {
		wasListed[id] = true
	}

	var outOfBand []PolicyItem
	for _, l := range live {
		if declared[l.Id] {
			continue
		}
		if wasListed[l.Id] {
			body.Positions = append(body.Positions, l.Id)
			continue
		}
		outOfBand = append(outOfBand, l)
	}
	return body, outOfBand
}

// SeedListed returns the ids Read records when the section has no record yet, and false when one exists.
func SeedListed(existing []byte, live []PolicyItem) ([]string, bool) {
	if existing != nil {
		return nil, false
	}
	ids := []string{}
	for _, l := range live {
		ids = append(ids, l.Id)
	}
	return ids, true
}

// Converged reports whether the section already holds exactly body's rules, in body's order.
func Converged(body PositionsBody, live []PolicyItem) bool {
	if len(body.Positions) != len(live) {
		return false
	}
	for i, id := range body.Positions {
		if live[i].Id != id {
			return false
		}
	}
	return true
}
