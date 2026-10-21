// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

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
	description, ok := s.Attributes["description"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("description is %T, expected StringAttribute", s.Attributes["description"])
	}
	hasTrimCheck := false
	for _, v := range description.Validators {
		if _, ok := v.(noSurroundingWhitespace); ok {
			hasTrimCheck = true
		}
	}
	if !hasTrimCheck {
		t.Error("description has no noSurroundingWhitespace validator: a padded value would fail the apply")
	}

	// classification defaults to "Unclassified", so removing it from
	// configuration clears the classification tag.
	classification, ok := s.Attributes["classification"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("classification is %T, expected StringAttribute", s.Attributes["classification"])
	}
	if classification.Default == nil {
		t.Error("classification has no Default: removing it from configuration would not clear it")
	}

	// category cannot be cleared through the API, so it stays Computed and is
	// pinned to state; without the pin every unconfigured category plans unknown.
	category, ok := s.Attributes["category"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("category is %T, expected StringAttribute", s.Attributes["category"])
	}
	if !category.Computed {
		t.Error("category is not Computed: the server-assigned \"Uncategorized\" would contradict a null plan")
	}
	if category.Default != nil {
		t.Error("category has a Default: the API rejects \"Uncategorized\" on write")
	}
	if len(category.PlanModifiers) == 0 {
		t.Error("category is not pinned to state: it would go unknown on every plan")
	}

	// type is fixed by the path and tags/tagIDs do not round-trip, so all three
	// are ignored in generator_config.yml.
	for _, name := range []string{"type", "tags", "tag_ids"} {
		if _, ok := s.Attributes[name]; ok {
			t.Errorf("%s is back in the schema: it must stay ignored in generator_config.yml", name)
		}
	}

	// id must be pinned, or every plan shows it going unknown.
	id, ok := s.Attributes["id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("id is %T, expected StringAttribute", s.Attributes["id"])
	}
	if len(id.PlanModifiers) == 0 {
		t.Error("id is not pinned to state: it would go unknown on every plan")
	}
}
