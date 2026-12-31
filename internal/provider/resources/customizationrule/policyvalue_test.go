// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_customization_rule"
)

// The server returns the value's real JSON type. Each must decode, and come out
// as the text jsonencode would have produced.
func TestPolicyValueDecodesAnyJSON(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ wire, want string }{
		"boolean":        {`true`, `true`},
		"array, spaced":  {`[ "a.example.com",  "b.example.com" ]`, `["a.example.com","b.example.com"]`},
		"string":         {`"C:\\alt.exe"`, `"C:\\alt.exe"`},
		"object, spaced": {`{ "a": 1,  "b": 2 }`, `{"a":1,"b":2}`},
		"number":         {`42`, `42`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var p EnterpriseBrowserPolicy
			if err := json.Unmarshal([]byte(`{"policy":"X","value":`+tc.wire+`}`), &p); err != nil {
				t.Fatalf("decoding: %v", err)
			}
			if string(p.Value) != tc.want {
				t.Errorf("value = %s, want %s", p.Value, tc.want)
			}
		})
	}
}

// jsonencode(true) is the text `true`; it must reach the API as a boolean, not
// as the string "true".
func TestPolicyValueEncodesRaw(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ value, want string }{
		"boolean": {`true`, `{"policy":"X","value":true}`},
		"array":   {`["a.example.com"]`, `{"policy":"X","value":["a.example.com"]}`},
		"string":  {`"C:\\alt.exe"`, `{"policy":"X","value":"C:\\alt.exe"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(EnterpriseBrowserPolicy{Policy: "X", Value: PolicyValue(tc.value)})
			if err != nil {
				t.Fatalf("encoding: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
		})
	}

	if _, err := json.Marshal(EnterpriseBrowserPolicy{Policy: "X", Value: `C:\alt.exe`}); err == nil {
		t.Error("text that is not JSON was encoded instead of failing")
	}
}

// The type is a string underneath, so the reflection that writes state must
// carry it into the string attribute unchanged.
func TestStateFromAPIEnterprisePolicyValue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	api := decodeResponse(t)
	api.Controls = &Controls{EnterpriseBrowserPolicies: &EnterpriseBrowserPoliciesControl{
		Mode:     "enabled",
		Policies: []EnterpriseBrowserPolicy{{Policy: "HighEfficiencyModeEnabled", Value: `true`}},
	}}

	var diags diag.Diagnostics
	m := StateFromAPI(ctx, api, gen.CustomizationRuleModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}

	tv, err := m.Controls.ToTerraformValue(ctx)
	if err != nil {
		t.Fatalf("controls to terraform value: %v", err)
	}
	at := tftypes.NewAttributePath().WithAttributeName("enterprise_browser_policies").
		WithAttributeName("policies").WithElementKeyInt(0).WithAttributeName("value")
	got, _, err := tftypes.WalkAttributePath(tv, at)
	if err != nil {
		t.Fatalf("walking to value: %v", err)
	}
	v, ok := got.(tftypes.Value)
	if !ok {
		t.Fatalf("value is %T, not a tftypes.Value", got)
	}
	var s string
	if err := v.As(&s); err != nil {
		t.Fatalf("value as string: %v", err)
	}
	if s != `true` {
		t.Errorf("value in state = %q, want %q", s, `true`)
	}
}
