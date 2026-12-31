// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securitysection

import (
	"context"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/core/testkit"
)

// core.UseStateForUnknown panics on a path that no longer resolves.
func TestSchema(t *testing.T) {
	t.Parallel()
	testkit.AssertSchema(t, Schema(context.Background()))
}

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

	// Also prismabrowser_policy_positions': the number positioning produces.
	if _, ok := s.Attributes["priority"]; ok {
		t.Error("priority is back in the schema: it must stay ignored in generator_config.yml")
	}
}
