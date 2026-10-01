// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared_test

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// The dimension shapes the generated scope declares. Built by hand rather than
// imported from a generated package so the validator is tested on the shape it
// documents, not on one resource's copy of it.
var dimensionAttrs = map[string]map[string]attr.Type{
	"device_groups": {"device_groups": types.ListType{ElemType: types.StringType}, "is_any": types.BoolType},
	"locations":     {"locations": types.ListType{ElemType: types.StringType}, "is_any": types.BoolType},
	"private_ips":   {"private_ips": types.ListType{ElemType: types.StringType}, "is_any": types.BoolType},
	"public_ips":    {"public_ips": types.ListType{ElemType: types.StringType}, "is_any": types.BoolType},
	"users": {
		"users":       types.ListType{ElemType: types.StringType},
		"user_groups": types.ListType{ElemType: types.StringType},
		"is_any":      types.BoolType,
	},
}

func scopeTypes() map[string]attr.Type {
	out := map[string]attr.Type{}
	for name, attrs := range dimensionAttrs {
		out[name] = types.ObjectType{AttrTypes: attrs}
	}
	return out
}

// scopeWith builds a scope where every dimension is null except the named one.
func scopeWith(t *testing.T, name string, values map[string]attr.Value) basetypes.ObjectValue {
	t.Helper()
	attrs := map[string]attr.Value{}
	for dim := range dimensionAttrs {
		attrs[dim] = types.ObjectNull(dimensionAttrs[dim])
	}
	if values != nil {
		full := map[string]attr.Value{}
		for a, typ := range dimensionAttrs[name] {
			if list, ok := typ.(types.ListType); ok {
				full[a] = types.ListNull(list.ElemType)
			} else {
				full[a] = types.BoolNull()
			}
		}
		for k, v := range values {
			full[k] = v
		}
		attrs[name] = types.ObjectValueMust(dimensionAttrs[name], full)
	}
	return types.ObjectValueMust(scopeTypes(), attrs)
}

func strList(ids ...string) types.List {
	vals := make([]attr.Value, 0, len(ids))
	for _, id := range ids {
		vals = append(vals, types.StringValue(id))
	}
	return types.ListValueMust(types.StringType, vals)
}

func TestValidateScope(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		scope   basetypes.ObjectValue
		wantErr string
	}{
		{"null scope", types.ObjectNull(scopeTypes()), ""},
		{"unknown scope", types.ObjectUnknown(scopeTypes()), ""},
		{
			"is_any alone",
			scopeWith(t, "users", map[string]attr.Value{"is_any": types.BoolValue(true)}),
			"",
		},
		{
			"ids alone",
			scopeWith(t, "users", map[string]attr.Value{"users": strList("u1")}),
			"",
		},
		{
			"is_any false beside ids",
			scopeWith(t, "users", map[string]attr.Value{
				"is_any": types.BoolValue(false), "users": strList("u1")}),
			"",
		},
		{
			"empty list beside is_any is not a conflict",
			scopeWith(t, "users", map[string]attr.Value{
				"is_any": types.BoolValue(true), "users": strList()}),
			"",
		},
		{
			"is_any with ids",
			scopeWith(t, "users", map[string]attr.Value{
				"is_any": types.BoolValue(true), "users": strList("u1")}),
			"Conflicting scope dimension",
		},
		{
			"is_any with user_groups",
			scopeWith(t, "users", map[string]attr.Value{
				"is_any": types.BoolValue(true), "user_groups": strList("g1")}),
			"Conflicting scope dimension",
		},
		{
			"is_any with ids on locations",
			scopeWith(t, "locations", map[string]attr.Value{
				"is_any": types.BoolValue(true), "locations": strList("IL")}),
			"Conflicting scope dimension",
		},
		{
			// An id from a resource that does not exist yet says nothing about
			// whether it conflicts, so it must not fail the plan.
			"is_any with an unknown list",
			scopeWith(t, "users", map[string]attr.Value{
				"is_any": types.BoolValue(true),
				"users":  types.ListUnknown(types.StringType)}),
			"",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var diags diag.Diagnostics
			shared.ValidateScope(ctx, tc.scope, &diags)

			switch {
			case tc.wantErr == "" && diags.HasError():
				t.Fatalf("unexpected error: %v", diags.Errors())
			case tc.wantErr != "" && !diags.HasError():
				t.Fatalf("expected an error containing %q, got none", tc.wantErr)
			case tc.wantErr != "":
				if !strings.Contains(diags.Errors()[0].Summary(), tc.wantErr) {
					t.Fatalf("error %q does not contain %q", diags.Errors()[0].Summary(), tc.wantErr)
				}
			}
		})
	}
}
