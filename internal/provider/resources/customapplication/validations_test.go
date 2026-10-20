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

// No credentials needed: the validator is pure.
func TestNoSurroundingWhitespace(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		value     types.String
		wantError bool
	}{
		{"plain text", types.StringValue("Internal tools"), false},
		{"inner spaces are fine", types.StringValue("Internal  tools"), false},
		{"empty", types.StringValue(""), false},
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
			noSurroundingWhitespace{}.ValidateString(context.Background(), req, &resp)
			if resp.Diagnostics.HasError() != tt.wantError {
				t.Errorf("HasError() = %v, want %v; diagnostics: %v", resp.Diagnostics.HasError(), tt.wantError, resp.Diagnostics)
			}
		})
	}
}
