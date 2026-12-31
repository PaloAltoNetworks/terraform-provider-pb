// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customtypes_test

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/customtypes"
)

func TestCidrBlockSemanticEquals(t *testing.T) {
	for _, tc := range []struct {
		prior, proposed string
		want            bool
	}{
		{"1.1.1.1", "1.1.1.1/32", true},
		{"1.1.1.1/32", "1.1.1.1", true},
		{"1.1.1.1", "1.1.1.1", true},
		{"8.8.8.0/24", "8.8.8.0/24", true},
		{"2001:db8::1", "2001:db8::1/128", true},
		{"1.1.1.1", "1.1.1.2/32", false},
		{"1.1.1.1", "1.1.1.1/24", false},
		// The API does not mask host bits, so neither does the comparison.
		{"8.8.8.8/24", "8.8.8.0/24", false},
		{"nope", "nope", false},
	} {
		t.Run(tc.prior+" vs "+tc.proposed, func(t *testing.T) {
			prior := customtypes.CidrBlockValue{StringValue: types.StringValue(tc.prior)}
			proposed := customtypes.CidrBlockValue{StringValue: types.StringValue(tc.proposed)}
			got, diags := prior.StringSemanticEquals(context.Background(), proposed)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", diags)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
