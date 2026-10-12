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

// The payload is asserted as JSON rather than as a Go struct, because the
// mistakes worth catching are mistakes in the encoding: a framework type left in
// the body marshals as its internal struct, an unconfigured attribute emitted as
// null instead of omitted clears the field server-side, and a json tag that does
// not match the API's camelCase is silently dropped.
//
// internal/provider/resources/signinrule/body_test.go is the worked example.
func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	t.Fatal("TODO: assert the payload BodyFromPlan produces, then delete this line")

	for _, tc := range []struct {
		name string
		plan func() gen.CustomizationSectionModel
		want string
	}{
		{
			// Nothing optional configured: everything unset must be absent from
			// the payload, not present and null.
			name: "minimal",
			plan: func() gen.CustomizationSectionModel {
				return gen.CustomizationSectionModel{
					Name: types.StringValue("example"),
				}
			},
			want: `{"name":"example"}`,
		},
		{
			// An unknown is an attribute the practitioner did not configure. It
			// must be omitted, exactly like a null.
			name: "unknown optionals are omitted",
			plan: func() gen.CustomizationSectionModel {
				return gen.CustomizationSectionModel{
					Name: types.StringValue("example"),
				}
			},
			want: `{"name":"example"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var diags diag.Diagnostics
			body := BodyFromPlan(context.Background(), tc.plan(), &diags)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", diags)
			}
			testkit.AssertBodyJSON(t, body, tc.want)
		})
	}
}
