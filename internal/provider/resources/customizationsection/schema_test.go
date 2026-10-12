// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
)

// TestSchema runs the schema lint and, in doing so, the overrides in schema.go —
// core.Optional and friends panic on a path that no longer resolves, so a field
// renamed in the spec fails here rather than silently disabling an override.
//
// No credentials needed: this runs on every pull request.
func TestSchema(t *testing.T) {
	t.Parallel()
	testkit.AssertSchema(t, Schema(context.Background()))
}

// TODO: assert the specific corrections this resource depends on, so that a
// regenerated schema which quietly reverts one fails loudly. For example:
//
//	if s.Attributes["description"].IsComputed() {
//	    t.Error("description is Computed: removing it from configuration would be ignored")
//	}
