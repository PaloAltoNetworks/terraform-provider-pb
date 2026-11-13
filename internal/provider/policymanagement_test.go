// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	pschema "github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

var policyManagementType = map[string]attr.Type{
	"access_and_data": types.StringType, "sign_in": types.StringType, "security": types.StringType, "customization": types.StringType,
}

func block(access, signIn, security, customization types.String) types.Object {
	return types.ObjectValueMust(policyManagementType, map[string]attr.Value{
		"access_and_data": access, "sign_in": signIn, "security": security, "customization": customization,
	})
}

func providerSchema(t *testing.T) pschema.Schema {
	t.Helper()
	var resp provider.SchemaResponse
	New("test")().Schema(t.Context(), provider.SchemaRequest{}, &resp)
	return resp.Schema
}

func TestPolicyManagementSchemaIsValid(t *testing.T) {
	s := providerSchema(t)
	if d := s.ValidateImplementation(t.Context()); d.HasError() {
		t.Fatalf("invalid schema: %v", d)
	}
	nested, ok := s.Attributes["policy_management"].(pschema.SingleNestedAttribute)
	if !ok || !nested.Optional {
		t.Fatalf("policy_management must be an optional nested attribute, got %T", s.Attributes["policy_management"])
	}
	for _, name := range []string{"access_and_data", "sign_in", "security", "customization"} {
		attribute, ok := nested.Attributes[name].(pschema.StringAttribute)
		if !ok || !attribute.Optional {
			t.Errorf("%s must be an optional string, got %T", name, nested.Attributes[name])
		}
	}
	if len(nested.Attributes) != 4 {
		t.Errorf("one attribute per policy type, got %d", len(nested.Attributes))
	}
}

func TestPolicyManagementValuesAreValidated(t *testing.T) {
	nested, _ := providerSchema(t).Attributes["policy_management"].(pschema.SingleNestedAttribute)
	attribute, _ := nested.Attributes["access_and_data"].(pschema.StringAttribute)

	for value, wantErr := range map[string]bool{"policy": false, "sections": false, "section": true, "everything": true, "": true} {
		var resp validator.StringResponse
		for _, v := range attribute.Validators {
			v.ValidateString(t.Context(), validator.StringRequest{Path: path.Root("x"), ConfigValue: types.StringValue(value)}, &resp)
		}
		if resp.Diagnostics.HasError() != wantErr {
			t.Errorf("%q: error = %v, want %v", value, resp.Diagnostics.HasError(), wantErr)
		}
	}
}

func TestPolicyManagementModes(t *testing.T) {
	str, null, unknown := types.StringValue, types.StringNull(), types.StringUnknown()

	t.Run("no block means nothing is set", func(t *testing.T) {
		modes, d := policyManagementModes(t.Context(), types.ObjectNull(policyManagementType))
		if d.HasError() || len(modes) != 0 {
			t.Errorf("got %v %v", modes, d)
		}
	})

	t.Run("only what is set comes back, by policy type", func(t *testing.T) {
		modes, d := policyManagementModes(t.Context(), block(str("sections"), null, str("policy"), null))
		if d.HasError() {
			t.Fatal(d)
		}
		if len(modes) != 2 || modes[shared.PolicyAccessAndData] != "sections" || modes[shared.PolicySecurity] != "policy" {
			t.Errorf("got %v", modes)
		}
	})

	t.Run("every attribute reaches its own policy type", func(t *testing.T) {
		modes, _ := policyManagementModes(t.Context(), block(str("sections"), str("sections"), str("sections"), str("sections")))
		for _, policyType := range []string{shared.PolicyAccessAndData, shared.PolicySignIn, shared.PolicySecurity, shared.PolicyCustomization} {
			if modes[policyType] != "sections" {
				t.Errorf("%s: got %q", policyType, modes[policyType])
			}
		}
	})

	t.Run("an unknown block is an error", func(t *testing.T) {
		if _, d := policyManagementModes(t.Context(), types.ObjectUnknown(policyManagementType)); !d.HasError() {
			t.Error("want an error")
		}
	})

	t.Run("an unknown attribute is an error that names it", func(t *testing.T) {
		_, d := policyManagementModes(t.Context(), block(null, unknown, null, null))
		if !d.HasError() {
			t.Fatal("want an error")
		}
		withPath, ok := d.Errors()[0].(diag.DiagnosticWithPath)
		if !ok || withPath.Path().String() != "policy_management.sign_in" {
			t.Errorf("got %v", d.Errors()[0])
		}
	})
}

func TestPolicyManagementWarnsOnlyWhereItChangesNothing(t *testing.T) {
	modes := map[string]string{
		shared.PolicyAccessAndData: shared.ManageSections,
		shared.PolicySignIn:        shared.ManageSections,
		shared.PolicySecurity:      shared.ManagePolicy,
	}
	d := policyManagementWarnings(modes)
	if len(d.Warnings()) != 1 || len(d.Errors()) != 0 {
		t.Fatalf("only sign_in = sections is a no-op, got %v", d)
	}
	withPath, ok := d.Warnings()[0].(diag.DiagnosticWithPath)
	if !ok || withPath.Path().String() != "policy_management.sign_in" {
		t.Errorf("got %v", d.Warnings()[0])
	}
	if d := policyManagementWarnings(nil); len(d) != 0 {
		t.Errorf("got %v", d)
	}
}

func configure(t *testing.T, policyManagement types.Object) provider.ConfigureResponse {
	t.Helper()
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"token"}`))
	}))
	t.Cleanup(auth.Close)

	s := providerSchema(t)
	holder := tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(t.Context()), nil)}
	model := Model{
		ClientID: types.StringValue("id"), ClientSecret: types.StringValue("secret"), TSGID: types.StringNull(),
		Endpoint: types.StringValue("https://api.example.test"), AuthURL: types.StringValue(auth.URL),
		SkipCredentialsValidation: types.BoolNull(), PolicyManagement: policyManagement,
	}
	if d := holder.Set(t.Context(), model); d.HasError() {
		t.Fatal(d)
	}
	var resp provider.ConfigureResponse
	New("test")().Configure(t.Context(), provider.ConfigureRequest{Config: tfsdk.Config{Schema: s, Raw: holder.Raw}}, &resp)
	return resp
}

func clientOf(t *testing.T, resp provider.ConfigureResponse) *client.Client {
	t.Helper()
	c, ok := resp.ResourceData.(*client.Client)
	if !ok {
		t.Fatalf("resource data is %T: %v", resp.ResourceData, resp.Diagnostics)
	}
	return c
}

func TestConfigureKeepsPolicyManagementOnTheClient(t *testing.T) {
	null := types.StringNull()

	t.Run("a setting reaches the resources through the client", func(t *testing.T) {
		resp := configure(t, block(types.StringValue("sections"), null, null, null))
		if resp.Diagnostics.HasError() {
			t.Fatal(resp.Diagnostics)
		}
		c := clientOf(t, resp)
		if got := shared.PolicyManagementOf(c, shared.PolicyAccessAndData); got != shared.ManageSections {
			t.Errorf("access-and-data: got %q", got)
		}
		if got := shared.PolicyManagementOf(c, shared.PolicySignIn); got != shared.ManagePolicy {
			t.Errorf("a policy type that is not set stays on policy: got %q", got)
		}
		if resp.DataSourceData != resp.ResourceData || resp.ActionData != resp.ResourceData {
			t.Error("data sources and actions must get the same client")
		}
	})

	t.Run("no block is the default for every policy type", func(t *testing.T) {
		resp := configure(t, types.ObjectNull(policyManagementType))
		c := clientOf(t, resp)
		if got := shared.PolicyManagementOf(c, shared.PolicyAccessAndData); got != shared.ManagePolicy {
			t.Errorf("got %q", got)
		}
		if len(resp.Diagnostics) != 0 {
			t.Errorf("got %v", resp.Diagnostics)
		}
	})

	t.Run("a setting that changes nothing yet warns and still configures", func(t *testing.T) {
		resp := configure(t, block(null, types.StringValue("sections"), null, null))
		if resp.Diagnostics.HasError() || len(resp.Diagnostics.Warnings()) != 1 {
			t.Fatalf("got %v", resp.Diagnostics)
		}
		clientOf(t, resp)
	})

	t.Run("an unknown attribute stops the configuration", func(t *testing.T) {
		resp := configure(t, block(types.StringUnknown(), null, null, null))
		if !resp.Diagnostics.HasError() || resp.ResourceData != nil {
			t.Errorf("got %v, resource data %v", resp.Diagnostics, resp.ResourceData)
		}
	})
}
