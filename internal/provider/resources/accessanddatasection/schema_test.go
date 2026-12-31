// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/core/testkit"
)

// Runs the lint and the overrides: core.UseStateForUnknown panics on a path that
// no longer resolves.
func TestSchema(t *testing.T) {
	t.Parallel()
	testkit.AssertSchema(t, Schema(context.Background()))
}

// Asserted so a regenerated schema that reverts one fails here, not on a tenant.
func TestSchemaShape(t *testing.T) {
	t.Parallel()
	s := Schema(context.Background())

	// Ordering belongs to prismabrowser_policy_positions.
	if _, ok := s.Attributes["positioning"]; ok {
		t.Error("positioning is back in the schema: it must stay ignored in generator_config.yml")
	}

	// A query parameter the generator turns into an attribute.
	if _, ok := s.Attributes["configuration_version"]; ok {
		t.Error("configuration_version is back in the schema: it must stay ignored in generator_config.yml")
	}

	if !testkit.Attribute(t, s, "name").IsRequired() {
		t.Error("name must be Required: it is the only thing a practitioner sets")
	}

	// Must never gain a UseStateForUnknown: the server recomputes it.
	// Ignored for the same reason as positioning: prismabrowser_policy_positions owns
	// ordering, and priority is the number it produces.
	if _, ok := s.Attributes["priority"]; ok {
		t.Error("priority is back in the schema: it must stay ignored in generator_config.yml")
	}
}
