// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
)

// Lints the schema every registered resource actually serves.
//
// Each resource's own schema_test.go calls testkit.AssertSchema, but that is
// opt-in: a new resource is linted only if whoever wrote it remembered the
// line. Driving it from the registry instead means registering a resource is
// the only step, which is already impossible to forget.
//
// The schema here is the one the provider serves — generated, then rewritten by
// the overrides in Schema(). The soften_conditionally_required transform runs
// long before those, so a clean IR says nothing about what comes out the far
// end. That is what makes this worth running rather than linting the generated
// schemas directly.
func TestRegisteredResourceSchemas(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for _, newResource := range resources {
		r := newResource()

		var meta resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "pb"}, &meta)

		t.Run(meta.TypeName, func(t *testing.T) {
			t.Parallel()

			var resp resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("building the schema: %v", resp.Diagnostics.Errors())
			}
			for _, p := range core.Lint(resp.Schema) {
				t.Errorf("%s", p)
			}
		})
	}
}
