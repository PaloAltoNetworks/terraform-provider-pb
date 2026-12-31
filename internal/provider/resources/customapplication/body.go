// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/generated/resource_custom_application"
)

// BodyFromPlan converts the planned Custom Application into the create (POST)
// payload. PatchBodyFromPlan builds the update (PATCH) payload.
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

		// "" for an unconfigured description: the schema Default plans "", and it
		// is how the API clears a description (it rejects null, and a PATCH keeps
		// an omitted field). A description computed elsewhere in the configuration
		// is unknown here and omitted; the framework resolves it before apply.
		Description: core.OptionalString(plan.Description),

		// Always sent: null clears the category, and a PATCH keeps an omitted one.
		Category: core.OptionalString(plan.Category),

		IconId: core.OptionalString(plan.IconId),

		UrlPatterns: core.StringsFrom(ctx, plan.Urls, diags),
	}
	body.Urls = urlsToBody(body.UrlPatterns)

	return body
}

// PatchBodyFromPlan converts the planned Custom Application into the update
// (PATCH) payload. It differs from BodyFromPlan only in having no icon_id.
func PatchBodyFromPlan(ctx context.Context, plan gen.CustomApplicationModel, diags *diag.Diagnostics) PatchBody {
	body := PatchBody{
		Type:           "custom",
		Name:           plan.Name.ValueString(),
		Classification: core.OptionalString(plan.Classification),
		Description:    core.OptionalString(plan.Description),

		// Always sent: null clears the category, and a PATCH keeps an omitted one.
		Category: core.OptionalString(plan.Category),

		UrlPatterns: core.StringsFrom(ctx, plan.Urls, diags),
	}
	body.Urls = urlsToBody(body.UrlPatterns)

	return body
}

// urlsToBody wraps each url pattern for the wire. Copied from
// prismabrowser_access_and_data_rule (accessanddatarule/body.go). strictMode is always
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
