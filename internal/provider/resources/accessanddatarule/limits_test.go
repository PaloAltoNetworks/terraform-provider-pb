// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// attrAt returns the attribute at a dotted path through single nested attributes.
func attrAt(t *testing.T, s schema.Schema, dotted string) schema.Attribute {
	t.Helper()
	parts := strings.Split(dotted, ".")
	attrs := s.Attributes
	for i, p := range parts {
		a, ok := attrs[p]
		if !ok {
			t.Fatalf("%s: no attribute %q", dotted, p)
		}
		if i == len(parts)-1 {
			return a
		}
		nested, ok := a.(schema.SingleNestedAttribute)
		if !ok {
			t.Fatalf("%s: %q is not a single nested attribute", dotted, p)
		}
		attrs = nested.Attributes
	}
	return nil
}

// stringLimitFails runs every validator on the string attribute at dotted with a value of n characters.
func stringLimitFails(t *testing.T, s schema.Schema, dotted string, n int) bool {
	t.Helper()
	a, ok := attrAt(t, s, dotted).(schema.StringAttribute)
	if !ok {
		t.Fatalf("%s is not a string attribute", dotted)
	}
	req := validator.StringRequest{Path: path.Root("x"), ConfigValue: types.StringValue(strings.Repeat("a", n))}
	for _, v := range a.Validators {
		resp := &validator.StringResponse{}
		v.ValidateString(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			return true
		}
	}
	return false
}

// listLimitFails runs every validator on the list attribute at dotted with n distinct elements.
func listLimitFails(t *testing.T, s schema.Schema, dotted string, n int) bool {
	t.Helper()
	a, ok := attrAt(t, s, dotted).(schema.ListAttribute)
	if !ok {
		t.Fatalf("%s is not a list attribute", dotted)
	}
	elems := make([]attr.Value, n)
	for i := range elems {
		elems[i] = types.StringValue(fmt.Sprintf("x%d", i))
	}
	req := validator.ListRequest{Path: path.Root("x"), ConfigValue: types.ListValueMust(types.StringType, elems)}
	for _, v := range a.Validators {
		resp := &validator.ListResponse{}
		v.ValidateList(context.Background(), req, resp)
		if resp.Diagnostics.HasError() {
			return true
		}
	}
	return false
}

// TestStringLimitsMatchAPI pins the longest string the public API accepts: the limit passes, one more fails.
func TestStringLimitsMatchAPI(t *testing.T) {
	t.Parallel()
	s := Schema(context.Background())

	cases := []struct {
		path  string
		limit int
	}{
		{"name", 350},
		{"description", 300},
		{"data_controls.clipboard.data_in.custom_dialog_text.description", 500},
		{"data_controls.clipboard.data_out.custom_dialog_text.description", 500},
		{"data_controls.file_protection.file_download.custom_dialog_text.description", 500},
		{"data_controls.file_protection.file_upload.custom_dialog_text.description", 500},
		{"access.custom_dialog_text.description", 5000},
		{"access.enforce_redirect_dialog_text.description", 5000},
		{"access.open_in_prisma_browser.custom_dialog_text.description", 5000},
		{"data_controls.print.custom_dialog_text.description", 360},
		{"data_controls.clipboard.data_out.custom_dialog_text.title", 80},
		{"access.custom_dialog_text.title", 80},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			t.Parallel()
			if stringLimitFails(t, s, c.path, c.limit) {
				t.Errorf("%d characters is rejected, the API accepts up to %d", c.limit, c.limit)
			}
			if !stringLimitFails(t, s, c.path, c.limit+1) {
				t.Errorf("%d characters is accepted, the API rejects above %d", c.limit+1, c.limit)
			}
		})
	}
}

// TestCustomExtensionsLimitMatchesAPI pins the longest custom_extensions list the public API accepts.
func TestCustomExtensionsLimitMatchesAPI(t *testing.T) {
	t.Parallel()
	s := Schema(context.Background())

	for _, p := range []string{
		"data_controls.file_protection.file_download.file_type_filter.custom_extensions",
		"data_controls.file_protection.file_upload.file_type_filter.custom_extensions",
	} {
		t.Run(p, func(t *testing.T) {
			t.Parallel()
			if listLimitFails(t, s, p, 1000) {
				t.Errorf("1000 extensions is rejected, the API accepts up to 1000")
			}
			if !listLimitFails(t, s, p, 1001) {
				t.Errorf("1001 extensions is accepted, the API rejects above 1000")
			}
		})
	}
}
