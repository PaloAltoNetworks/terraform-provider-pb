// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
)

// Asserted as JSON: the mistakes worth catching are encoding mistakes.
func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		plan Model
		want string
	}{
		{
			name: "name only",
			plan: Model{Name: types.StringValue("engineering")},
			want: `{"name":"engineering"}`,
		},
		{
			// SectionPatchRequest is additionalProperties:false, so sending id
			// is a 400.
			name: "server-owned attributes are never sent",
			plan: Model{
				Name: types.StringValue("engineering"),
				Id:   types.StringValue("0SR01M39JXX5K01FQZ9KTW439EGMB"),
			},
			want: `{"name":"engineering"}`,
		},
		{
			// Unknown must not reach the payload as the framework's own struct.
			name: "unknown id",
			plan: Model{
				Name: types.StringValue("engineering"),
				Id:   types.StringUnknown(),
			},
			want: `{"name":"engineering"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			body := BodyFromPlan(context.Background(), tc.plan, &diags)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", diags.Errors())
			}
			testkit.AssertBodyJSON(t, body, tc.want)
		})
	}
}

func TestPositionsFromPlan(t *testing.T) {
	t.Parallel()

	items := []ItemModel{
		{Id: types.StringValue("0RLb"), Name: types.StringValue("b")},
		{Id: types.StringValue("0RLa"), Name: types.StringValue("a")},
	}
	listedBefore := []string{"0RLa", "0RLleaving"}
	live := []PolicyItem{
		{Type: "Rule", Id: "0RLa"},
		{Type: "Rule", Id: "0RLoob"},
		{Type: "Rule", Id: "0RLleaving"},
	}

	body, outOfBand := PositionsFromPlan(items, listedBefore, live)

	testkit.AssertBodyJSON(t, body, `{"positions":["0RLb","0RLa","0RLleaving"]}`)
	if len(outOfBand) != 1 || outOfBand[0].Id != "0RLoob" {
		t.Errorf("out-of-band: got %+v, want only 0RLoob", outOfBand)
	}
}

// On create nothing was listed before, so every unlisted rule is out-of-band.
func TestPositionsFromPlanWithoutPrior(t *testing.T) {
	t.Parallel()

	items := []ItemModel{{Id: types.StringValue("0RLa"), Name: types.StringValue("a")}}
	live := []PolicyItem{{Type: "Rule", Id: "0RLoob"}}

	body, outOfBand := PositionsFromPlan(items, nil, live)

	testkit.AssertBodyJSON(t, body, `{"positions":["0RLa"]}`)
	if len(outOfBand) != 1 || outOfBand[0].Id != "0RLoob" {
		t.Errorf("out-of-band: got %+v, want only 0RLoob", outOfBand)
	}
}

// Read seeds the record from the live rules only when it is absent, and never overwrites one.
func TestSeedListed(t *testing.T) {
	t.Parallel()

	live := []PolicyItem{{Type: "Rule", Id: "0RLa"}, {Type: "Rule", Id: "0RLb"}}

	ids, ok := SeedListed(nil, live)
	if !ok {
		t.Fatal("key absent: want seeded")
	}
	testkit.AssertBodyJSON(t, ids, `["0RLa","0RLb"]`)

	if _, ok := SeedListed([]byte(`["0RLa"]`), live); ok {
		t.Error("key present: want left alone")
	}
	if _, ok := SeedListed([]byte(`[]`), live); ok {
		t.Error("empty key present: want left alone")
	}
}

func TestConverged(t *testing.T) {
	t.Parallel()

	live := []PolicyItem{{Type: "Rule", Id: "0RLa"}, {Type: "Rule", Id: "0RLb"}}

	if !Converged(PositionsBody{Positions: []string{"0RLa", "0RLb"}}, live) {
		t.Error("same order: want converged")
	}
	if Converged(PositionsBody{Positions: []string{"0RLb", "0RLa"}}, live) {
		t.Error("swapped: want not converged")
	}
	if Converged(PositionsBody{Positions: []string{"0RLa", "0RLb", "0RLc"}}, live) {
		t.Error("a rule that is not in the section yet: want not converged")
	}
}
