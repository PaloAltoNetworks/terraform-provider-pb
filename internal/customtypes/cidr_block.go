// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package customtypes holds framework custom types that the generated schemas
// reference through scripts/transforms.
package customtypes

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

var (
	_ basetypes.StringTypable                    = CidrBlockType{}
	_ basetypes.StringValuableWithSemanticEquals = CidrBlockValue{}
)

// CidrBlockType is a string holding an IP address or a CIDR block. The API
// normalizes a bare address to its single-host block ("1.1.1.1" reads back as
// "1.1.1.1/32"), so the two are semantically equal.
type CidrBlockType struct {
	basetypes.StringType
}

func (t CidrBlockType) Equal(o attr.Type) bool {
	other, ok := o.(CidrBlockType)
	if !ok {
		return false
	}
	return t.StringType.Equal(other.StringType)
}

func (t CidrBlockType) String() string {
	return "customtypes.CidrBlockType"
}

func (t CidrBlockType) ValueFromString(_ context.Context, in basetypes.StringValue) (basetypes.StringValuable, diag.Diagnostics) {
	return CidrBlockValue{StringValue: in}, nil
}

func (t CidrBlockType) ValueFromTerraform(ctx context.Context, in tftypes.Value) (attr.Value, error) {
	attrValue, err := t.StringType.ValueFromTerraform(ctx, in)
	if err != nil {
		return nil, err
	}
	stringValue, ok := attrValue.(basetypes.StringValue)
	if !ok {
		return nil, fmt.Errorf("unexpected value type of %T", attrValue)
	}
	return CidrBlockValue{StringValue: stringValue}, nil
}

func (t CidrBlockType) ValueType(_ context.Context) attr.Value {
	return CidrBlockValue{}
}

type CidrBlockValue struct {
	basetypes.StringValue
}

func (v CidrBlockValue) Equal(o attr.Value) bool {
	other, ok := o.(CidrBlockValue)
	if !ok {
		return false
	}
	return v.StringValue.Equal(other.StringValue)
}

func (v CidrBlockValue) Type(_ context.Context) attr.Type {
	return CidrBlockType{}
}

func (v CidrBlockValue) StringSemanticEquals(_ context.Context, newValuable basetypes.StringValuable) (bool, diag.Diagnostics) {
	var diags diag.Diagnostics
	newValue, ok := newValuable.(CidrBlockValue)
	if !ok {
		diags.AddError("Semantic Equality Check Error",
			fmt.Sprintf("Expected value type %T but got value type %T. Please report this to the provider developers.", v, newValuable))
		return false, diags
	}

	prior, ok := parseCidrBlock(v.ValueString())
	if !ok {
		return false, diags
	}
	proposed, ok := parseCidrBlock(newValue.ValueString())
	if !ok {
		return false, diags
	}
	return prior == proposed, diags
}

func parseCidrBlock(s string) (netip.Prefix, bool) {
	if strings.Contains(s, "/") {
		prefix, err := netip.ParsePrefix(s)
		return prefix, err == nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true
}
