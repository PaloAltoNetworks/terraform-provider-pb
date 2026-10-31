// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"strings"
	"testing"

	fwprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// config builds a provider configuration value from the real schema, so the
// test breaks if an attribute is renamed or retyped.
func config(t *testing.T, extensions []string, delay, pageCap *int64) tfsdk.Config {
	t.Helper()
	p := &orderpocProvider{}
	var sresp fwprovider.SchemaResponse
	p.Schema(context.Background(), fwprovider.SchemaRequest{}, &sresp)
	typ := sresp.Schema.Type().TerraformType(context.Background()).(tftypes.Object)

	ext := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, nil)
	if extensions != nil {
		vals := make([]tftypes.Value, len(extensions))
		for i, e := range extensions {
			vals[i] = tftypes.NewValue(tftypes.String, e)
		}
		ext = tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, vals)
	}
	var delayVal tftypes.Value
	if delay == nil {
		delayVal = tftypes.NewValue(tftypes.Number, nil)
	} else {
		delayVal = tftypes.NewValue(tftypes.Number, *delay)
	}
	capVal := tftypes.NewValue(tftypes.Number, nil)
	if pageCap != nil {
		capVal = tftypes.NewValue(tftypes.Number, *pageCap)
	}
	raw := tftypes.NewValue(typ, map[string]tftypes.Value{
		"data_file":               tftypes.NewValue(tftypes.String, nil),
		"call_log":                tftypes.NewValue(tftypes.String, nil),
		"extensions":              ext,
		"write_delay_ms":          delayVal,
		"allow_concurrent_writes": tftypes.NewValue(tftypes.Bool, nil),
		"page_size_cap":           capVal,
		"management":              tftypes.NewValue(tftypes.String, nil),
	})
	return tfsdk.Config{Schema: sresp.Schema, Raw: raw}
}

func validate(t *testing.T, cfg tfsdk.Config) string {
	t.Helper()
	var resp fwprovider.ValidateConfigResponse
	(&orderpocProvider{}).ValidateConfig(context.Background(), fwprovider.ValidateConfigRequest{Config: cfg}, &resp)
	var msgs []string
	for _, d := range resp.Diagnostics.Errors() {
		msgs = append(msgs, d.Summary()+": "+d.Detail())
	}
	return strings.Join(msgs, "\n")
}

func TestValidateConfig(t *testing.T) {
	neg, zero := int64(-1), int64(0)
	cases := []struct {
		name    string
		ext     []string
		delay   *int64
		pageCap *int64
		wantErr string
	}{
		{"nothing set", nil, nil, nil, ""},
		{"known extensions", []string{"positions", "release-section-rules", "replace-policy"}, nil, nil, ""},
		{"unknown extension", []string{"positions", "teleport"}, nil, nil, `"teleport" is not a mock API extension`},
		{"negative delay", nil, &neg, nil, "cannot be negative"},
		{"zero page size cap", nil, nil, &zero, "must be at least 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := validate(t, config(t, tc.ext, tc.delay, tc.pageCap))
			if tc.wantErr == "" && got != "" {
				t.Errorf("unexpected error: %s", got)
			}
			if tc.wantErr != "" && !strings.Contains(got, tc.wantErr) {
				t.Errorf("want error containing %q, got %q", tc.wantErr, got)
			}
		})
	}
}
