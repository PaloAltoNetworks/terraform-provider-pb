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

	// positioning is write-only and must not be Computed at any level, or an
	// unset one stays unknown after apply.
	for _, path := range []string{
		"positioning",
		"positioning.target",
		"positioning.target.anchor",
		"positioning.target.section_id",
		"positioning.target.position",
	} {
		if testkit.Attribute(t, s, path).IsComputed() {
			t.Errorf("%s is Computed: an unset write-only attribute stays unknown after apply", path)
		}
	}

	// priority must stay unpinned: the server recomputes it whenever the rule
	// moves, so a pinned value is contradicted by the apply.
	priority, ok := s.Attributes["priority"].(schema.Int64Attribute)
	if !ok {
		t.Fatalf("priority is %T, expected Int64Attribute", s.Attributes["priority"])
	}
	if len(priority.PlanModifiers) != 0 {
		t.Error("priority carries a plan modifier: it is recomputed whenever the rule moves and must not be pinned to state")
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
