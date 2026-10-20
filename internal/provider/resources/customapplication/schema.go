// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_custom_application"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
//
// The generator marks description, classification and category Optional+Computed.
// Update is a PATCH, so an attribute left out of the body keeps its stored value;
// each override below decides what removing the attribute from the configuration
// means, based on what the API accepts (measured on staging, see README.md).
func Schema(ctx context.Context) schema.Schema {
	s := gen.CustomApplicationResourceSchema(ctx)

	// description: nothing server-side assigns it, so Computed would make removing
	// it from configuration a no-op. Plain Optional makes null mean "no
	// description". Because PATCH keeps an omitted field, body.go sends "" for a
	// null description (the API clears on "" and rejects null), and state.go folds
	// the "" it reads back into null with core.StringOrNull.
	core.Optional(&s, "description")

	// The API trims description before storing it. Reject surrounding
	// whitespace at plan time rather than fail the apply on the mismatch; see
	// validations.go.
	description := s.Attributes["description"].(schema.StringAttribute)
	description.Validators = append(description.Validators, noSurroundingWhitespace{})
	s.Attributes["description"] = description

	// classification: the API always returns one ("Unclassified" when the app has
	// no classification tag), and sending "Unclassified" removes the tag. A Default
	// makes an unconfigured classification plan "Unclassified", so removing it
	// from configuration clears it, and an app created without one reads back the
	// same value. A Default requires Computed, which the generator already set.
	classification := s.Attributes["classification"].(schema.StringAttribute)
	classification.Default = stringdefault.StaticString("Unclassified")
	s.Attributes["classification"] = classification

	// category: the server assigns "Uncategorized" when it is omitted on create,
	// but rejects that value on write ("unrecognized category: Uncategorized") and
	// also rejects "" and null, so a category, once set, cannot be cleared. It
	// stays Optional+Computed, and pinning it to state keeps plans quiet: an
	// unconfigured category plans its last known value instead of going unknown.
	// Removing a set category from configuration is rejected at plan time by
	// validateCategoryRemoval (plan.go), rather than silently kept.
	core.UseStateForUnknown(&s, "category")

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}
