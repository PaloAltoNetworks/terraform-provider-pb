// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_section"
)

// Asserted as JSON: the mistakes worth catching are encoding mistakes.
func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		plan gen.CustomizationSectionModel
		want string
	}{
		{
			name: "name only",
			plan: gen.CustomizationSectionModel{Name: types.StringValue("branding")},
			want: `{"name":"branding"}`,
		},
		{
			// SectionPatchRequest is additionalProperties:false, so sending id
			// is a 400.
			name: "server-owned attributes are never sent",
			plan: gen.CustomizationSectionModel{
				Name: types.StringValue("branding"),
				Id:   types.StringValue("0SR01M4TJSXPR2T5XRKJ6K1GZ4V0Y"),
			},
			want: `{"name":"branding"}`,
		},
		{
			// Unknown must not reach the payload as the framework's own struct.
			name: "unknown id",
			plan: gen.CustomizationSectionModel{
				Name: types.StringValue("branding"),
				Id:   types.StringUnknown(),
			},
			want: `{"name":"branding"}`,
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
