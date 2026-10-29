// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func testSchema() schema.Schema {
	return schema.Schema{Attributes: map[string]schema.Attribute{
		"description": schema.StringAttribute{Optional: true, Computed: true},
		"domains":     schema.ListAttribute{Optional: true, ElementType: types.StringType},
		"users":       schema.SetAttribute{Optional: true, ElementType: types.StringType},
		"login": schema.SingleNestedAttribute{Optional: true, Attributes: map[string]schema.Attribute{
			"mfa_required": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
		}},
	}}
}

func TestRejectEmpty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testSchema()
	RejectEmpty(&s, "description", "domains", "users")

	description, _ := s.Attributes["description"].(schema.StringAttribute)
	domains, _ := s.Attributes["domains"].(schema.ListAttribute)
	users, _ := s.Attributes["users"].(schema.SetAttribute)
	empty := []attr.Value{}
	one := []attr.Value{types.StringValue("a")}

	for name, tc := range map[string]struct {
		run       func() int
		wantError bool
	}{
		"empty string": {run: func() int {
			return validateString(ctx, description.Validators, types.StringValue(""))
		}, wantError: true},
		"non-empty string": {run: func() int {
			return validateString(ctx, description.Validators, types.StringValue("a"))
		}},
		"null string": {run: func() int {
			return validateString(ctx, description.Validators, types.StringNull())
		}},
		"unknown string": {run: func() int {
			return validateString(ctx, description.Validators, types.StringUnknown())
		}},
		"empty list": {run: func() int {
			return validateList(ctx, domains.Validators, types.ListValueMust(types.StringType, empty))
		}, wantError: true},
		"non-empty list": {run: func() int {
			return validateList(ctx, domains.Validators, types.ListValueMust(types.StringType, one))
		}},
		"empty set": {run: func() int {
			return validateSet(ctx, users.Validators, types.SetValueMust(types.StringType, empty))
		}, wantError: true},
		"null set": {run: func() int {
			return validateSet(ctx, users.Validators, types.SetNull(types.StringType))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.run(); (got > 0) != tc.wantError {
				t.Errorf("errors = %d, want error: %v", got, tc.wantError)
			}
		})
	}

	if !description.Computed {
		t.Error("RejectEmpty dropped Computed; it should only add a validator")
	}
}

func TestRejectFalse(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testSchema()
	RejectFalse(&s, "login.mfa_required")

	mfa := mfaRequired(s)
	if mfa.Computed {
		t.Error("mfa_required is still Computed")
	}
	if mfa.Default != nil {
		t.Error("mfa_required still has a default, which would plan the rejected false")
	}
	if got := validateBool(ctx, mfa.Validators, types.BoolValue(false)); got != 1 {
		t.Errorf("false: errors = %d, want 1", got)
	}
	for _, v := range []types.Bool{types.BoolValue(true), types.BoolNull(), types.BoolUnknown()} {
		if got := validateBool(ctx, mfa.Validators, v); got != 0 {
			t.Errorf("%v: errors = %d, want 0", v, got)
		}
	}
}

func TestNoDefault(t *testing.T) {
	t.Parallel()
	s := testSchema()
	NoDefault(&s, "login.mfa_required")

	mfa := mfaRequired(s)
	if mfa.Default != nil {
		t.Error("mfa_required still has a default")
	}
	if !mfa.Computed {
		t.Error("NoDefault dropped Computed; the server still fills the value in")
	}
}

func mfaRequired(s schema.Schema) schema.BoolAttribute {
	login, _ := s.Attributes["login"].(schema.SingleNestedAttribute)
	mfa, _ := login.Attributes["mfa_required"].(schema.BoolAttribute)
	return mfa
}

func validateString(ctx context.Context, vs []validator.String, v types.String) int {
	var resp validator.StringResponse
	for _, val := range vs {
		val.ValidateString(ctx, validator.StringRequest{Path: path.Root("x"), ConfigValue: v}, &resp)
	}
	return resp.Diagnostics.ErrorsCount()
}

func validateList(ctx context.Context, vs []validator.List, v types.List) int {
	var resp validator.ListResponse
	for _, val := range vs {
		val.ValidateList(ctx, validator.ListRequest{Path: path.Root("x"), ConfigValue: v}, &resp)
	}
	return resp.Diagnostics.ErrorsCount()
}

func validateSet(ctx context.Context, vs []validator.Set, v types.Set) int {
	var resp validator.SetResponse
	for _, val := range vs {
		val.ValidateSet(ctx, validator.SetRequest{Path: path.Root("x"), ConfigValue: v}, &resp)
	}
	return resp.Diagnostics.ErrorsCount()
}

func validateBool(ctx context.Context, vs []validator.Bool, v types.Bool) int {
	var resp validator.BoolResponse
	for _, val := range vs {
		val.ValidateBool(ctx, validator.BoolRequest{Path: path.Root("x"), ConfigValue: v}, &resp)
	}
	return resp.Diagnostics.ErrorsCount()
}
