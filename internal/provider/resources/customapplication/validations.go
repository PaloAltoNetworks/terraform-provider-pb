// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// Runs offline, before Configure, so nothing here may call the API.
//
// The generated schema already enforces the spec's own constraints:
// classification's enum, description's 2500-character limit, url uniqueness
// and the url count bounds. What is left is the rules the handler enforces in Go.
// The ones checked here reject every input the server would store differently
// from how it was sent, since state would then contradict the configuration
// and the apply would fail with "Provider produced inconsistent result after
// apply". README.md lists each case. The rest need tenant or catalog data
// (category, the url count limit, name uniqueness) and stay with the server.

// validDescription rejects a description the API would not store as sent.
//
// The API trims description before storing it, so " text " would read back as
// "text". The trim is strings.TrimSpace in the cloud-apps handler
// (application_utils.go, parseCreateInput and parseBasePatchInput), which this
// matches. And "" is stored as no description, which state.go reads back as
// null, so the practitioner leaves the attribute out instead.
type validDescription struct{}

func (validDescription) Description(_ context.Context) string {
	return "must not be empty or start or end with whitespace"
}

func (v validDescription) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString stays quiet on null and unknown: a value interpolated from
// another resource is unknown here, and rejecting it would break a working
// configuration.
func (validDescription) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	value := req.ConfigValue.ValueString()
	if value == "" {
		resp.Diagnostics.AddAttributeError(req.Path, "Empty description",
			fmt.Sprintf("The API stores an empty %s as no description, so Terraform would report an inconsistent "+
				"result. Leave %s out of the configuration to have no description.", req.Path, req.Path))
		return
	}
	if value == strings.TrimSpace(value) {
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Leading or trailing whitespace",
		fmt.Sprintf("The API trims %s before storing it, so %q would be stored as %q and Terraform would "+
			"report an inconsistent result. Remove the surrounding whitespace.",
			req.Path, value, strings.TrimSpace(value)))
}

// urlStoredAsSent rejects a url the API would store rewritten. It is applied
// to each element of urls.
type urlStoredAsSent struct{}

func (urlStoredAsSent) Description(_ context.Context) string {
	return "must be lowercase, with no www. host, query string, fragment or surrounding whitespace"
}

func (v urlStoredAsSent) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString stays quiet on null and unknown, like validDescription.
func (urlStoredAsSent) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	value := req.ConfigValue.ValueString()
	stored := storedURL(value)
	if value == stored {
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Url would be stored rewritten",
		fmt.Sprintf("The API stores %q as %q (it lowercases and trims urls, drops a leading www. from the host, "+
			"and drops a query string or fragment), so Terraform would report an inconsistent result. "+
			"Write the url as %q.", value, stored, stored))
}

// storedURL is the form the API stores a custom application url in, as
// measured on staging (README.md). It mirrors the rewrites in cloud-apps
// handlers/applications/custom_app_urls.go
// (TransformCustomAppUrlToInternalRepresentation), not its rejections: a url
// with no or an unsupported scheme, or no top-level domain, is left for the
// server to reject with its own error.
func storedURL(url string) string {
	s := strings.ToLower(strings.TrimSpace(url))
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		s = scheme + "://" + strings.TrimPrefix(rest, "www.")
	}
	return s
}
