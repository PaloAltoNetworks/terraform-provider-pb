// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_custom_application"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
//
// The generator marks description, classification, category and icon_id Optional+Computed.
// Update is a PATCH, so an attribute left out of the body keeps its stored value;
// each override below decides what removing the attribute from the configuration
// means, based on what the API accepts (measured on staging, see README.md).
func Schema(ctx context.Context) schema.Schema {
	s := gen.CustomApplicationResourceSchema(ctx)

	// description: omitted and "" mean the same thing, "no description", and both
	// are sent as "". The API clears a description on "" and rejects null, and
	// update is a PATCH, so an omitted field would keep the old value; a Default
	// of "" makes an unconfigured description plan "" and removing it from the
	// configuration clears it. State reads "" back as "", so a configured "" and an
	// omitted description both converge without any special-casing in state.go.
	// A Default requires Computed, which the generator already set.
	//
	// The API also trims description before storing it, so reject surrounding
	// whitespace at plan time rather than fail the apply on the mismatch; see
	// validations.go.
	description := stringAttribute(s, "description")
	description.Default = stringdefault.StaticString("")
	description.Validators = append(description.Validators, validDescription{})
	s.Attributes["description"] = description

	// The API rejects a url that is not normalized (scheme and host case,
	// www., query, whitespace). Reject those at plan time; see validations.go.
	urls := listAttribute(s, "urls")
	urls.Validators = append(urls.Validators, listvalidator.ValueStringsAre(urlStoredAsSent{}))
	s.Attributes["urls"] = urls

	// classification: the API always returns one ("Unclassified" when the app has
	// no classification tag), and sending "Unclassified" removes the tag. A Default
	// makes an unconfigured classification plan "Unclassified", so removing it
	// from configuration clears it, and an app created without one reads back the
	// same value. A Default requires Computed, which the generator already set.
	classification := stringAttribute(s, "classification")
	classification.Default = stringdefault.StaticString("Unclassified")
	s.Attributes["classification"] = classification

	// category: an application without one reads back null, and body.go sends
	// null to clear it, so removing it from configuration clears it. icon_id is
	// never filled in by the server either.
	core.Optional(&s, "category", "icon_id")

	// The API rejects category = "" on every path.
	category := stringAttribute(s, "category")
	category.Validators = append(category.Validators, stringvalidator.LengthAtLeast(1))
	s.Attributes["category"] = category

	// icon_id can be set on create only: the PATCH body has no iconId.
	iconID := stringAttribute(s, "icon_id")
	iconID.PlanModifiers = append(iconID.PlanModifiers, stringplanmodifier.RequiresReplace())
	// state.go reads "" as null, so icon_id = "" would contradict its plan after apply.
	iconID.Validators = append(iconID.Validators, stringvalidator.LengthAtLeast(1))
	s.Attributes["icon_id"] = iconID

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}

// stringAttribute returns a top-level string attribute for editing. It panics,
// like the core helpers, if the attribute is missing or no longer a string, so
// a regenerated schema fails TestSchema instead of silently skipping the edit.
func stringAttribute(s schema.Schema, name string) schema.StringAttribute {
	a, ok := s.Attributes[name].(schema.StringAttribute)
	if !ok {
		panic(fmt.Sprintf("schema override %q: is %T, expected schema.StringAttribute", name, s.Attributes[name]))
	}
	return a
}

// listAttribute is stringAttribute for a top-level list attribute.
func listAttribute(s schema.Schema, name string) schema.ListAttribute {
	a, ok := s.Attributes[name].(schema.ListAttribute)
	if !ok {
		panic(fmt.Sprintf("schema override %q: is %T, expected schema.ListAttribute", name, s.Attributes[name]))
	}
	return a
}
