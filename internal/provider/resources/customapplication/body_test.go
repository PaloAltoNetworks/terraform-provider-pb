// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_custom_application"
)

// The payload is asserted as JSON rather than as a Go struct, because the
// mistakes worth catching are mistakes in the encoding: a framework type left in
// the body marshals as its internal struct, an unconfigured attribute emitted as
// null instead of omitted is rejected or clears the field server-side, and a
// json tag that does not match the API's camelCase is silently dropped.
func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	urls := func(patterns ...string) types.List {
		values := make([]attr.Value, 0, len(patterns))
		for _, p := range patterns {
			values = append(values, types.StringValue(p))
		}
		return types.ListValueMust(types.StringType, values)
	}

	// plan builds what the framework plans for a configuration that sets only
	// name and urls: classification and description get their Defaults, and
	// category is unknown on create.
	plan := func() gen.CustomApplicationModel {
		return gen.CustomApplicationModel{
			Id:             types.StringUnknown(),
			Name:           types.StringValue("example"),
			Description:    types.StringValue(""),
			Classification: types.StringValue("Unclassified"),
			Category:       types.StringUnknown(),
			Urls:           urls("*://example.com/*"),
		}
	}

	for _, tc := range []struct {
		name string
		plan func() gen.CustomApplicationModel
		want string
	}{
		{
			// type is always sent (the discriminator); the description Default
			// plans "", which is sent so a PATCH clears it; an unknown category is
			// omitted.
			name: "minimal",
			plan: plan,
			want: `{
			  "type": "custom",
			  "name": "example",
			  "description": "",
			  "classification": "Unclassified",
			  "urls": [{"url": "*://example.com/*", "strict_mode": true}]
			}`,
		},
		{
			name: "every attribute configured",
			plan: func() gen.CustomApplicationModel {
				m := plan()
				m.Description = types.StringValue("Internal tools")
				m.Classification = types.StringValue("Sanctioned")
				m.Category = types.StringValue("Analytics")
				return m
			},
			want: `{
			  "type": "custom",
			  "name": "example",
			  "description": "Internal tools",
			  "classification": "Sanctioned",
			  "category": "Analytics",
			  "urls": [{"url": "*://example.com/*", "strict_mode": true}]
			}`,
		},
		{
			// Every url is wrapped with strict_mode true, in the configured order,
			// and the plain url list itself never reaches the wire.
			name: "urls are wrapped with strict_mode",
			plan: func() gen.CustomApplicationModel {
				m := plan()
				m.Urls = urls("*://example.com/*", "https://b.test/path/*")
				return m
			},
			want: `{
			  "type": "custom",
			  "name": "example",
			  "description": "",
			  "classification": "Unclassified",
			  "urls": [
			    {"url": "*://example.com/*", "strict_mode": true},
			    {"url": "https://b.test/path/*", "strict_mode": true}
			  ]
			}`,
		},
		{
			// The state pin plans "Uncategorized" on every update of an app that
			// has no category. The API rejects it on write, so it is omitted.
			name: "Uncategorized is omitted",
			plan: func() gen.CustomApplicationModel {
				m := plan()
				m.Category = types.StringValue("Uncategorized")
				return m
			},
			want: `{
			  "type": "custom",
			  "name": "example",
			  "description": "",
			  "classification": "Unclassified",
			  "urls": [{"url": "*://example.com/*", "strict_mode": true}]
			}`,
		},
		{
			// description = "" in the configuration plans the same "" as an omitted
			// description, and is sent as "" (the API's way to clear it).
			name: "configured empty description is sent",
			plan: func() gen.CustomApplicationModel {
				m := plan()
				m.Description = types.StringValue("")
				return m
			},
			want: `{
			  "type": "custom",
			  "name": "example",
			  "description": "",
			  "classification": "Unclassified",
			  "urls": [{"url": "*://example.com/*", "strict_mode": true}]
			}`,
		},
		{
			// The API rejects a null description, so a null plan (which the Default
			// rules out) must be omitted, never sent as null.
			name: "null description is omitted",
			plan: func() gen.CustomApplicationModel {
				m := plan()
				m.Description = types.StringNull()
				return m
			},
			want: `{
			  "type": "custom",
			  "name": "example",
			  "classification": "Unclassified",
			  "urls": [{"url": "*://example.com/*", "strict_mode": true}]
			}`,
		},
		{
			// A description computed elsewhere in the configuration is unknown at
			// plan time and must be omitted, not sent as "".
			name: "unknown description is omitted",
			plan: func() gen.CustomApplicationModel {
				m := plan()
				m.Description = types.StringUnknown()
				return m
			},
			want: `{
			  "type": "custom",
			  "name": "example",
			  "classification": "Unclassified",
			  "urls": [{"url": "*://example.com/*", "strict_mode": true}]
			}`,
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
