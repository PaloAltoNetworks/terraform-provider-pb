// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/defaults"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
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

	// description defaults to "", so omitted and "" are the same value and
	// removing it from configuration clears it (a PATCH keeps an omitted field).
	description, ok := s.Attributes["description"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("description is %T, expected StringAttribute", s.Attributes["description"])
	}
	if description.Default == nil {
		t.Error("description has no Default: removing it from configuration would not clear it")
	} else {
		var resp defaults.StringResponse
		description.Default.DefaultString(context.Background(), defaults.StringRequest{}, &resp)
		if resp.PlanValue != types.StringValue("") {
			t.Errorf("description Default = %v, want \"\"", resp.PlanValue)
		}
	}
	hasDescriptionCheck := false
	for _, v := range description.Validators {
		if _, ok := v.(validDescription); ok {
			hasDescriptionCheck = true
		}
	}
	if !hasDescriptionCheck {
		t.Error("description has no validDescription validator: a padded value would fail the apply")
	}

	// urls must reject a url the API would reject as not normalized, and an empty list.
	urls, ok := s.Attributes["urls"].(schema.ListAttribute)
	if !ok {
		t.Fatalf("urls is %T, expected ListAttribute", s.Attributes["urls"])
	}
	if !hasListValidator(urls.Validators, urlStoredAsSent{}.Description(context.Background())) {
		t.Error("urls has no urlStoredAsSent validator: an uppercase or www. url would fail the apply")
	}
	if !hasListValidator(urls.Validators, "at least 1 elements") {
		t.Error("urls has no minimum size: urls = [] would only fail at apply")
	}
	if !hasListValidator(urls.Validators, "at most 5000 elements") {
		t.Error("urls has no maximum size: more than 5000 urls would only fail at apply")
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

	// category is plain Optional: removing it sends null, which clears it.
	category, ok := s.Attributes["category"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("category is %T, expected StringAttribute", s.Attributes["category"])
	}
	if category.Computed {
		t.Error("category is Computed: removing it from configuration would keep the old value")
	}
	if len(category.Validators) == 0 {
		t.Error("category has no LengthAtLeast(1) validator: category = \"\" would only fail at apply")
	}

	// icon_id can be set on create only, so a change must replace the application.
	iconID, ok := s.Attributes["icon_id"].(schema.StringAttribute)
	if !ok {
		t.Fatalf("icon_id is %T, expected StringAttribute", s.Attributes["icon_id"])
	}
	if iconID.Computed {
		t.Error("icon_id is Computed: an unconfigured icon_id would plan unknown")
	}
	if len(iconID.PlanModifiers) == 0 {
		t.Error("icon_id has no RequiresReplace: a change would be sent to a PATCH that ignores it")
	}
	if len(iconID.Validators) == 0 {
		t.Error("icon_id has no LengthAtLeast(1) validator: icon_id = \"\" would fail after apply")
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

// hasListValidator reports whether any validator's description contains want.
// ValueStringsAre wraps its element validators, so a type assertion cannot find
// them.
func hasListValidator(validators []validator.List, want string) bool {
	for _, v := range validators {
		if strings.Contains(v.Description(context.Background()), want) {
			return true
		}
	}
	return false
}
