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
// classification's enum, description's 2500-character limit and url
// uniqueness. What is left is the rules the handler enforces in Go, of which
// one is checked here; the rest need tenant or catalog data (category, the url
// count limit, name uniqueness) and stay with the server.

// noSurroundingWhitespace rejects a value with leading or trailing whitespace.
// The API trims description before storing it, so a configured " text " would
// read back as "text" and the apply would fail with "Provider produced
// inconsistent result after apply". The trim is strings.TrimSpace in the
// cloud-apps handler (application_utils.go, parseCreateInput and
// parseBasePatchInput), which this matches.
type noSurroundingWhitespace struct{}

func (noSurroundingWhitespace) Description(_ context.Context) string {
	return "must not start or end with whitespace"
}

func (v noSurroundingWhitespace) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString stays quiet on null and unknown: a value interpolated from
// another resource is unknown here, and rejecting it would break a working
// configuration.
func (noSurroundingWhitespace) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	value := req.ConfigValue.ValueString()
	if value == strings.TrimSpace(value) {
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Leading or trailing whitespace",
		fmt.Sprintf("The API trims %s before storing it, so %q would be stored as %q and Terraform would "+
			"report an inconsistent result. Remove the surrounding whitespace.",
			req.Path, value, strings.TrimSpace(value)))
}
