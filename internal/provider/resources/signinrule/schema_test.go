// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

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

// TestSchemaOverrides asserts the specific corrections the resource depends on,
// so that a regenerated schema that quietly reverts one fails loudly.
func TestSchemaOverrides(t *testing.T) {
	t.Parallel()
	s := Schema(context.Background())

	// description must be clearable: Computed would make removing it from
	// configuration a no-op.
	if s.Attributes["description"].IsComputed() {
		t.Error("description is Computed: removing it from configuration would be ignored")
	}

	// Ordering belongs to pb_policy_positions, so positioning is ignored in
	// generator_config.yml. If it comes back, a rule's own apply can move it
	// again and priority stops being safe to reason about.
	if _, ok := s.Attributes["positioning"]; ok {
		t.Error("positioning is back in the schema: it must stay ignored in generator_config.yml")
	}

	// priority and section are ignored for the same reason as positioning: the
	// server recomputes both on every move, and a move can come from a
	// pb_policy_positions change in the same apply, so this resource can
	// neither predict nor own them. The data source still reports both.
	if _, ok := s.Attributes["priority"]; ok {
		t.Error("priority is back in the schema: it must stay ignored in generator_config.yml")
	}
	if _, ok := s.Attributes["section"]; ok {
		t.Error("section is back in the schema: it must stay ignored in generator_config.yml")
	}

	// id, by contrast, must be pinned, or every plan shows it going unknown.
	id, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("id is %T, expected StringAttribute", s.Attributes["id"])
	}
	if len(id.PlanModifiers) == 0 {
		t.Error("id is not pinned to state: it would go unknown on every plan")
	}
}
