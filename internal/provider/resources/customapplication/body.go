// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_custom_application"
)

// BodyFromPlan converts the planned Custom Application into the request payload.
// The same body serves create (POST) and update (PATCH).
//
// Read the plan, not the config: it carries schema defaults and plan-modifier
// results. An unconfigured attribute is unknown, not null, and must be omitted —
// core.OptionalString and friends do that.
func BodyFromPlan(ctx context.Context, plan gen.CustomApplicationModel, diags *diag.Diagnostics) Body {
	body := Body{
		// The oneOf discriminator. The path already says custom, but the API
		// rejects a body without it; it is not a schema attribute.
		Type: "custom",

		// Required by the schema, so always known.
		Name: plan.Name.ValueString(),

		// Always known: the schema Default fills in "Unclassified", which is also
		// how the API clears the classification tag.
		Classification: core.OptionalString(plan.Classification),

		Description: descriptionBody(plan.Description),
		Category:    categoryBody(plan.Category),

		UrlPatterns: core.StringsFrom(ctx, plan.Urls, diags),
	}
	body.Urls = urlsToBody(body.UrlPatterns)

	return body
}

// descriptionBody sends "" for a null description. Update is a PATCH, so an
// omitted description would keep the old one; the API clears on "" and rejects
// null. On create "" stores an empty description, which reads back as "" and
// state.go folds to null, the same as never having one.
//
// Unknown (a value computed elsewhere in the configuration) is omitted, as
// core.OptionalString does; the framework resolves it before apply.
func descriptionBody(v types.String) *string {
	if v.IsUnknown() {
		return nil
	}
	if v.IsNull() {
		empty := ""
		return &empty
	}
	s := v.ValueString()
	return &s
}

// categoryBody omits "Uncategorized". The API assigns it when category is
// omitted on create but rejects it on write, and the state pin plans it on every
// update of an application that has no category. Omitting it gives the same
// result: the server default on create, the unchanged value on PATCH.
func categoryBody(v types.String) *string {
	s := core.OptionalString(v)
	if s == nil || strings.EqualFold(*s, serverDefaultCategory) {
		return nil
	}
	return s
}

// urlsToBody wraps each url pattern for the wire. Copied from
// pb_access_and_data_rule (accessanddatarule/body.go). strictMode is always
// true, and false is not supported: with false the server completes a partial
// url (adding `*://` and `/*`), so state would never match the configuration.
// Strict mode does not stop every rewrite; see the UrlInputBody comment.
func urlsToBody(patterns []string) []UrlInputBody {
	if patterns == nil {
		return nil
	}

	strictMode := true
	urls := make([]UrlInputBody, 0, len(patterns))
	for _, pattern := range patterns {
		urls = append(urls, UrlInputBody{URL: pattern, StrictMode: &strictMode})
	}
	return urls
}
