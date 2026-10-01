// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_section"
)

// Asserted as JSON: the mistakes worth catching are encoding mistakes.
func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		plan gen.AccessAndDataSectionModel
		want string
	}{
		{
			name: "name only",
			plan: gen.AccessAndDataSectionModel{Name: types.StringValue("engineering")},
			want: `{"name":"engineering"}`,
		},
		{
			// SectionPatchRequest is additionalProperties:false, so sending
			// either is a 400.
			name: "server-owned attributes are never sent",
			plan: gen.AccessAndDataSectionModel{
				Name:     types.StringValue("engineering"),
				Id:       types.StringValue("0SR01M39JXX5K01FQZ9KTW439EGMB"),
				Priority: types.Int64Value(3),
			},
			want: `{"name":"engineering"}`,
		},
		{
			// Unknown must not reach the payload as the framework's own struct.
			name: "unknown id and priority",
			plan: gen.AccessAndDataSectionModel{
				Name:     types.StringValue("engineering"),
				Id:       types.StringUnknown(),
				Priority: types.Int64Unknown(),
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
