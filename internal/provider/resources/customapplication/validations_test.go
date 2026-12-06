// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// No credentials needed: the validators are pure.
func TestValidDescription(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		value     types.String
		wantError bool
	}{
		{"plain text", types.StringValue("Internal tools"), false},
		{"inner spaces are fine", types.StringValue("Internal  tools"), false},
		{"empty is the same as omitted", types.StringValue(""), false},
		{"leading space", types.StringValue(" Internal tools"), true},
		{"trailing space", types.StringValue("Internal tools "), true},
		{"trailing newline", types.StringValue("Internal tools\n"), true},
		{"leading tab", types.StringValue("\tInternal tools"), true},
		{"only whitespace", types.StringValue("   "), true},
		{"null", types.StringNull(), false},
		{"unknown", types.StringUnknown(), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := validator.StringRequest{Path: path.Root("description"), ConfigValue: tt.value}
			var resp validator.StringResponse
			validDescription{}.ValidateString(context.Background(), req, &resp)
			if resp.Diagnostics.HasError() != tt.wantError {
				t.Errorf("HasError() = %v, want %v; diagnostics: %v", resp.Diagnostics.HasError(), tt.wantError, resp.Diagnostics)
			}
		})
	}
}

// The rows mirror the staging measurements in README.md.
func TestURLStoredAsSent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		value     types.String
		wantError bool
	}{
		{"wildcard scheme and path", types.StringValue("*://example.com/*"), false},
		{"wildcard subdomain", types.StringValue("*://*.example.com/*"), false},
		{"multi-part tld", types.StringValue("*://sub.example.co.uk/*"), false},
		{"https, no path", types.StringValue("https://example.com"), false},
		{"port", types.StringValue("https://example.com:8443/*"), false},
		{"ip address", types.StringValue("http://10.0.0.1/*"), false},
		{"www elsewhere in the host", types.StringValue("*://mywww.example.com/*"), false},
		{"uppercase host", types.StringValue("*://Example.COM/*"), true},
		{"uppercase path", types.StringValue("https://example.com/Path/*"), false},
		{"www host", types.StringValue("*://www.example.com/*"), true},
		{"query string", types.StringValue("https://example.com/path?q=1"), true},
		{"fragment", types.StringValue("https://app.example.com/*#/settings"), false},
		{"fragment with a character the browser reads as syntax is left to the server", types.StringValue("https://app.example.com/*#/page?x=1"), false},
		{"uppercase scheme", types.StringValue("HTTPS://example.com/*"), true},
		{"surrounding whitespace", types.StringValue(" *://example.com/* "), true},
		{"missing protocol is left to the server", types.StringValue("example.com"), false},
		{"unsupported protocol is left to the server", types.StringValue("ftp://example.com/*"), false},
		{"null", types.StringNull(), false},
		{"unknown", types.StringUnknown(), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := validator.StringRequest{Path: path.Root("urls").AtListIndex(0), ConfigValue: tt.value}
			var resp validator.StringResponse
			urlStoredAsSent{}.ValidateString(context.Background(), req, &resp)
			if resp.Diagnostics.HasError() != tt.wantError {
				t.Errorf("HasError() = %v, want %v; diagnostics: %v", resp.Diagnostics.HasError(), tt.wantError, resp.Diagnostics)
			}
		})
	}
}

func TestStoredURL(t *testing.T) {
	t.Parallel()

	tests := []struct{ in, want string }{
		{"*://Example.COM/*", "*://example.com/*"},
		{"HTTPS://example.com/*", "https://example.com/*"},
		{"https://example.com/Path/*", "https://example.com/Path/*"},
		{"*://www.example.com/*", "*://example.com/*"},
		{"https://example.com/path?q=1", "https://example.com/path"},
		{"https://app.example.com/*#/settings", "https://app.example.com/*#/settings"},
		{"https://app.example.com/*#a|b", "https://app.example.com/*#a|b"},
		{"https://app.example.com/Path/*?a=1#/settings", "https://app.example.com/Path/*#/settings"},
		{"https://app.example.com/*#", "https://app.example.com/*"},
		{" *://example.com/* ", "*://example.com/*"},
	}

	for _, tt := range tests {
		if got := storedURL(tt.in); got != tt.want {
			t.Errorf("storedURL(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
