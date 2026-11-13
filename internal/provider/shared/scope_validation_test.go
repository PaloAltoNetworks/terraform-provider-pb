// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// The dimension shapes the generated scope declares. Built by hand rather than
// imported from a generated package so the validator is tested on the shape it
// documents, not on one resource's copy of it.
var dimensionAttrs = map[string]map[string]attr.Type{
	"device_groups": {"device_groups": types.SetType{ElemType: types.StringType}, "is_any": types.BoolType},
	"locations":     {"locations": types.SetType{ElemType: types.StringType}, "is_any": types.BoolType},
	"private_ips":   {"private_ips": types.SetType{ElemType: types.StringType}, "is_any": types.BoolType},
	"public_ips":    {"public_ips": types.SetType{ElemType: types.StringType}, "is_any": types.BoolType},
	"users": {
		"users":       types.SetType{ElemType: types.StringType},
		"user_groups": types.SetType{ElemType: types.StringType},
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
			if set, ok := typ.(types.SetType); ok {
				full[a] = types.SetNull(set.ElemType)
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

func strList(ids ...string) types.Set {
	vals := make([]attr.Value, 0, len(ids))
	for _, id := range ids {
		vals = append(vals, types.StringValue(id))
	}
	return types.SetValueMust(types.StringType, vals)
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
				"users":  types.SetUnknown(types.StringType)}),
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

func TestValidateScopeRequiresIds(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		scope   basetypes.ObjectValue
		wantErr string
	}{
		{
			"is_any false with nothing named",
			scopeWith(t, "users", map[string]attr.Value{"is_any": types.BoolValue(false)}),
			"Empty scope dimension",
		},
		{
			"is_any false with an empty list",
			scopeWith(t, "locations", map[string]attr.Value{
				"is_any": types.BoolValue(false), "locations": strList()}),
			"Empty scope dimension",
		},
		{
			// users is satisfied by either list
			"is_any false with only user_groups",
			scopeWith(t, "users", map[string]attr.Value{
				"is_any": types.BoolValue(false), "user_groups": strList("g1")}),
			"",
		},
		{
			// an unknown list may yet hold entries
			"is_any false with an unknown list",
			scopeWith(t, "users", map[string]attr.Value{
				"is_any": types.BoolValue(false), "users": types.SetUnknown(types.StringType)}),
			"",
		},
		{
			"is_any unset with nothing named",
			scopeWith(t, "users", map[string]attr.Value{}),
			"",
		},
	} {
		t.Run(tc.name, func(t *testing.T) { expectDiag(t, ctx, tc.scope, tc.wantErr) })
	}
}

func TestValidateScopeLimitsIds(t *testing.T) {
	ctx := context.Background()
	ids := func(n int) types.Set {
		v := make([]attr.Value, 0, n)
		for i := range n {
			v = append(v, types.StringValue(strconv.Itoa(i)))
		}
		return types.SetValueMust(types.StringType, v)
	}

	expectDiag(t, ctx, scopeWith(t, "users", map[string]attr.Value{"users": ids(1000)}), "")
	expectDiag(t, ctx, scopeWith(t, "users", map[string]attr.Value{"users": ids(1001)}), "Too many scope entries")
}

func TestValidateScopeIPs(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name      string
		dimension string
		ips       types.Set
		wantErr   string
	}{
		{"public address", "public_ips", strList("8.8.8.8"), ""},
		{"public cidr", "public_ips", strList("8.8.8.0/24"), ""},
		{"private address", "private_ips", strList("10.0.0.1"), ""},
		{"private cidr", "private_ips", strList("192.168.0.0/16"), ""},
		{"lowest allowed prefix", "private_ips", strList("10.0.0.0/8"), ""},

		{"not an address", "public_ips", strList("nope"), "Invalid IP address"},
		{"ipv6", "public_ips", strList("2001:db8::1"), "Invalid IP address"},
		{"ipv6 cidr", "public_ips", strList("2001:db8::/32"), "Invalid IP address"},
		{"prefix too wide", "private_ips", strList("10.0.0.0/4"), "Invalid IP address"},
		{"prefix too narrow", "public_ips", strList("8.8.8.8/33"), "Invalid IP address"},
		{"private in public list", "public_ips", strList("10.0.0.1"), "Invalid IP address"},
		{"public in private list", "private_ips", strList("8.8.8.8"), "Invalid IP address"},
		// An exact duplicate is now rejected by the set type itself, before any
		// of our logic runs. Only a semantic duplicate still reaches us.
		{"duplicate", "public_ips", strList("8.8.8.8", "8.8.8.8"), "Duplicate Set Element"},
		{"same network different prefixes", "private_ips", strList("10.0.0.0/8", "10.0.0.0/16"), ""},
		{"same host bits different prefixes", "private_ips", strList("10.0.0.1/8", "10.0.0.0/8"), ""},
		{"bare address and its /32", "private_ips", strList("10.1.2.3", "10.1.2.3/32"), "Invalid IP address"},
		{"unknown list", "private_ips", types.SetUnknown(types.StringType), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectDiag(t, ctx, scopeWith(t, tc.dimension, map[string]attr.Value{tc.dimension: tc.ips}), tc.wantErr)
		})
	}
}

func TestValidateScopeIPPointsAtTheOtherList(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		dimension, ip, wantDetail string
	}{
		{"private_ips", "8.8.8.8", "it is a public address; put it in public_ips"},
		{"public_ips", "10.0.0.1", "it is a private address; put it in private_ips"},
	} {
		t.Run(tc.dimension, func(t *testing.T) {
			var diags diag.Diagnostics
			shared.ValidateScope(ctx, scopeWith(t, tc.dimension, map[string]attr.Value{tc.dimension: strList(tc.ip)}), &diags)
			if !diags.HasError() {
				t.Fatal("expected an error, got none")
			}
			if !strings.Contains(diags.Errors()[0].Detail(), tc.wantDetail) {
				t.Fatalf("detail %q does not contain %q", diags.Errors()[0].Detail(), tc.wantDetail)
			}
		})
	}
}

func expectDiag(t *testing.T, ctx context.Context, scope basetypes.ObjectValue, wantErr string) {
	t.Helper()
	var diags diag.Diagnostics
	shared.ValidateScope(ctx, scope, &diags)
	switch {
	case wantErr == "" && diags.HasError():
		t.Fatalf("unexpected error: %v", diags.Errors())
	case wantErr != "" && !diags.HasError():
		t.Fatalf("expected an error containing %q, got none", wantErr)
	case wantErr != "" && !strings.Contains(diags.Errors()[0].Summary(), wantErr):
		t.Fatalf("error %q does not contain %q", diags.Errors()[0].Summary(), wantErr)
	}
}

// scope minProperties: 1 in the spec, which the generator does not translate.
func TestValidateScopeRequiresADimension(t *testing.T) {
	ctx := context.Background()

	allNull := types.ObjectValueMust(scopeTypes(), func() map[string]attr.Value {
		m := map[string]attr.Value{}
		for dim := range dimensionAttrs {
			m[dim] = types.ObjectNull(dimensionAttrs[dim])
		}
		return m
	}())
	expectDiag(t, ctx, allNull, "Empty scope")

	// one dimension configured is enough, even empty
	expectDiag(t, ctx, scopeWith(t, "users", map[string]attr.Value{}), "")

	// an unknown dimension may yet be configured
	oneUnknown := types.ObjectValueMust(scopeTypes(), func() map[string]attr.Value {
		m := map[string]attr.Value{}
		for dim := range dimensionAttrs {
			m[dim] = types.ObjectNull(dimensionAttrs[dim])
		}
		m["users"] = types.ObjectUnknown(dimensionAttrs["users"])
		return m
	}())
	expectDiag(t, ctx, oneUnknown, "")
}

// A renamed dimension must fail loudly. Read by key, "users" would come back
// null and its conflicting is_any + users would pass without a word.
func TestValidateScopeRejectsAMismatchedObject(t *testing.T) {
	ctx := context.Background()

	attrTypes := map[string]attr.Type{}
	attrs := map[string]attr.Value{}
	for dim, typ := range dimensionAttrs {
		attrTypes[dim] = types.ObjectType{AttrTypes: typ}
		attrs[dim] = types.ObjectNull(typ)
	}
	conflicting := types.ObjectValueMust(dimensionAttrs["users"], map[string]attr.Value{
		"is_any":      types.BoolValue(true),
		"users":       strList("u1"),
		"user_groups": types.SetNull(types.StringType),
	})
	attrs["device_groups"] = types.ObjectValueMust(dimensionAttrs["device_groups"], map[string]attr.Value{
		"is_any":        types.BoolValue(true),
		"device_groups": types.SetNull(types.StringType),
	})
	delete(attrTypes, "users")
	delete(attrs, "users")
	attrTypes["userz"] = types.ObjectType{AttrTypes: dimensionAttrs["users"]}
	attrs["userz"] = conflicting

	var diags diag.Diagnostics
	shared.ValidateScope(ctx, types.ObjectValueMust(attrTypes, attrs), &diags)
	if !diags.HasError() {
		t.Fatal("expected an error for a scope object that does not match the schema, got none")
	}
}

func TestValidateScopeAtReportsUnderTheBasePath(t *testing.T) {
	both := scopeWith(t, "device_groups", map[string]attr.Value{
		"is_any":        types.BoolValue(true),
		"device_groups": types.SetValueMust(types.StringType, []attr.Value{types.StringValue("dg-1")}),
	})

	var atRoot diag.Diagnostics
	shared.ValidateScope(context.Background(), both, &atRoot)
	if len(atRoot.Errors()) != 1 {
		t.Fatalf("want one error, got %v", atRoot)
	}
	rootPath := func(d diag.Diagnostic) string {
		withPath, ok := d.(diag.DiagnosticWithPath)
		if !ok {
			t.Fatalf("want a diagnostic with a path, got %T", d)
		}
		return withPath.Path().String()
	}
	if got := rootPath(atRoot.Errors()[0]); got != "scope.device_groups" {
		t.Errorf("at the root: got %s", got)
	}

	var nested diag.Diagnostics
	base := path.Root("rules").AtListIndex(2).AtName("scope")
	shared.ValidateScopeAt(context.Background(), base, both, &nested)
	if len(nested.Errors()) != 1 {
		t.Fatalf("want one error, got %v", nested)
	}
	if got := rootPath(nested.Errors()[0]); got != "rules[2].scope.device_groups" {
		t.Errorf("under a container: got %s", got)
	}
}
