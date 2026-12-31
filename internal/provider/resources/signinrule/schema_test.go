// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/core/testkit"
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

	// Ordering belongs to prismabrowser_policy_positions, so positioning is ignored in
	// generator_config.yml. If it comes back, a rule's own apply can move it
	// again and priority stops being safe to reason about.
	if _, ok := s.Attributes["positioning"]; ok {
		t.Error("positioning is back in the schema: it must stay ignored in generator_config.yml")
	}

	// priority and section are ignored for the same reason as positioning: the
	// server recomputes both on every move, and a move can come from a
	// prismabrowser_policy_positions change in the same apply, so this resource can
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

// TestNameLengthCountsCharacters checks the limit is in characters, as the API counts it.
// "é" is 2 bytes, so a byte-counting validator rejects a 300-character name the API accepted.
func TestNameLengthCountsCharacters(t *testing.T) {
	t.Parallel()
	name, ok := Schema(context.Background()).Attributes["name"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("name is %T, expected StringAttribute", Schema(context.Background()).Attributes["name"])
	}

	validate := func(value string) bool {
		var failed bool
		for _, v := range name.Validators {
			resp := &validator.StringResponse{}
			v.ValidateString(context.Background(), validator.StringRequest{
				Path:        path.Root("name"),
				ConfigValue: types.StringValue(value),
			}, resp)
			failed = failed || resp.Diagnostics.HasError()
		}
		return !failed
	}

	if !validate(strings.Repeat("é", 300)) {
		t.Error("a 300-character name of 2-byte characters was rejected: the length is counted in bytes")
	}
	if validate(strings.Repeat("é", 301)) {
		t.Error("a 301-character name was accepted: the 300-character limit is not enforced")
	}
}
