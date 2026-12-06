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
// matches. "" is fine: it is stored as sent, and it is the same as leaving the
// attribute out (the schema Default). A whitespace-only value is trimmed to "",
// so it is rejected like any other padded value.
type validDescription struct{}

func (validDescription) Description(_ context.Context) string {
	return "must not start or end with whitespace"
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
	if value == strings.TrimSpace(value) {
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Leading or trailing whitespace",
		fmt.Sprintf("The API trims %s before storing it, so %q would be stored as %q and Terraform would "+
			"report an inconsistent result. Remove the surrounding whitespace, or use \"\" for no description.",
			req.Path, value, strings.TrimSpace(value)))
}

// urlStoredAsSent rejects a url the API would reject as not normalized. It is applied
// to each element of urls.
type urlStoredAsSent struct{}

func (urlStoredAsSent) Description(_ context.Context) string {
	return "must have a lowercase scheme and host, no www. host, no query string and no surrounding whitespace"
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
	resp.Diagnostics.AddAttributeError(req.Path, "Url is not in its normalized form",
		fmt.Sprintf("The API accepts only normalized urls (strict mode): it would reject %q, and the normalized "+
			"form is %q (the scheme and host are lowercase, with no leading www., no query string and no "+
			"surrounding whitespace). Write the url as %q.", value, stored, stored))
}

// storedURL is the normalized form of a custom application url, the only form
// the API accepts in strict mode, as measured on staging on 2026-12-03
// (README.md). The path and the fragment are kept as sent: the fragment's
// escaping is left to the server. A url with no or an unsupported scheme, or no
// top-level domain, is also left for the server to reject with its own error.
func storedURL(url string) string {
	s := strings.TrimSpace(url)

	fragment := ""
	if i := strings.Index(s, "#"); i >= 0 {
		s, fragment = s[:i], s[i:]
	}
	if fragment == "#" {
		fragment = ""
	}
	if i := strings.Index(s, "?"); i >= 0 {
		s = s[:i]
	}

	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return s + fragment
	}
	host, path := rest, ""
	if i := strings.Index(rest, "/"); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	host = strings.TrimPrefix(strings.ToLower(host), "www.")

	return strings.ToLower(scheme) + "://" + host + path + fragment
}
