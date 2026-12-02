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

// StateFromAPI folds a response into current — whatever Terraform already holds
// for this resource, which is the plan on create and update and the prior state
// on read.
//
// Every attribute is one the API returns, so each is assigned from the response
// unconditionally; an "only if empty" guard would hide genuine drift. The
// exceptions are category's spelling and icon_id's "", below.
//
// There are no nested objects, so no ObjectValueFrom bridge: the scalars map
// directly, and urls is a plain list of strings.
func StateFromAPI(ctx context.Context, api Response, current gen.CustomApplicationModel, diags *diag.Diagnostics) gen.CustomApplicationModel {
	m := current

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)

	// "" is a real value, not null: the schema Default plans "" for an
	// unconfigured description and body.go sends it, so the "" the API returns
	// for a cleared description is what the plan holds. An application created
	// without a description reads back with the field absent, which is the same
	// thing. Folding "" to null (core.StringOrNull) would contradict a configured
	// "" and fail the apply with "inconsistent result".
	description := ""
	if api.Description != nil {
		description = *api.Description
	}
	m.Description = types.StringValue(description)

	// Always returned: "Unclassified" when the app has no classification tag,
	// which is also the schema Default.
	m.Classification = types.StringPointerValue(api.Classification)

	m.Category = categoryState(api.Category, current.Category)

	// The API returns "" for a removed icon and null for one never set.
	m.IconId = core.StringOrNull(api.IconId)

	// body.go sends strict_mode true, so the server does not complete partial
	// urls; a url already in the server's stored form (lowercase, no www. host,
	// no query string or fragment, no surrounding whitespace) reads back exactly
	// as configured. Order is preserved. See README.md for the rewrites strict
	// mode does not prevent.
	urls, d := types.ListValueFrom(ctx, types.StringType, api.Urls)
	diags.Append(d...)
	m.Urls = urls

	return m
}

// categoryState keeps the configured spelling when it matches the stored
// category ignoring case. The API matches a category against the catalog
// case-insensitively and stores the catalog's spelling (configuring "analytics"
// stores "Analytics"), and the state must equal the configuration after apply.
// Any other difference is real and comes from the response.
func categoryState(api *string, current types.String) types.String {
	if api == nil {
		return types.StringNull()
	}
	if !current.IsNull() && !current.IsUnknown() && strings.EqualFold(current.ValueString(), *api) {
		return current
	}
	return types.StringValue(*api)
}
