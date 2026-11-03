// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// No credentials needed: validateCategoryRemoval is pure.
func TestValidateCategoryRemoval(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		config    types.String
		state     types.String
		wantError bool
	}{
		{"removing a set category", types.StringNull(), types.StringValue("Analytics"), true},
		{"setting Uncategorized over a set category", types.StringValue("Uncategorized"), types.StringValue("Analytics"), true},
		{"setting uncategorized in any case over a set category", types.StringValue("uncategorized"), types.StringValue("Analytics"), true},
		{"setting Uncategorized on an app without one", types.StringValue("Uncategorized"), types.StringValue("Uncategorized"), false},
		{"never had a category", types.StringNull(), types.StringValue("Uncategorized"), false},
		{"keeping the category", types.StringValue("Analytics"), types.StringValue("Analytics"), false},
		{"changing the category", types.StringValue("Business"), types.StringValue("Analytics"), false},
		{"setting a category for the first time", types.StringValue("Analytics"), types.StringValue("Uncategorized"), false},
		{"config not known yet", types.StringUnknown(), types.StringValue("Analytics"), false},
		{"no prior category in state", types.StringNull(), types.StringNull(), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			validateCategoryRemoval(tt.config, tt.state, &diags)
			if diags.HasError() != tt.wantError {
				t.Errorf("HasError() = %v, want %v; diagnostics: %v", diags.HasError(), tt.wantError, diags)
			}
		})
	}
}
