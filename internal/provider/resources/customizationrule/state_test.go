// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_customization_rule"
)

// A real GET, captured from staging and kept verbatim so the decoding is
// exercised too. Trimming it to the fields the test asserts would hide a json
// tag that does not match the API.
//
// Note what is *not* here: internalNetworkDetection has no agentDetection,
// even though the rule was created with agentDetection=false. The API returns
// that one only when true, which is what falsebooleans.go compensates for.
const recordedResponse = `{
  "controls": {
    "extensionForceInstall": {
      "extensions": [
        {
          "id": "abcdefghijklmnopabcdefghijklmnop",
          "installInIncognito": false,
          "pinned": true,
          "source": "chromeWebstore"
        }
      ]
    },
    "homePage": {
      "customUrl": "https://intranet.example.com",
      "mode": "customUrl",
      "recommended": false,
      "showHomePageButton": true
    },
    "incognito": {
      "action": "block"
    },
    "internalNetworkDetection": {
      "action": "enabled",
      "hostDetection": {
        "expectedIpAddresses": [
          "10.0.0.1"
        ],
        "fqdn": "intranet.example.com"
      }
    },
    "onboardingWizard": {
      "enabled": true,
      "steps": {
        "customize": {
          "enabled": true
        },
        "extension": {
          "enabled": true
        },
        "import": {
          "enabled": false
        },
        "mobile": {
          "enabled": true
        },
        "passwordManager": {
          "enabled": true
        },
        "policy": {
          "enabled": true
        },
        "restriction": {
          "enabled": true
        },
        "welcome": {
          "enabled": true,
          "title": "Welcome"
        }
      }
    },
    "themeColor": {
      "color": "#102A43",
      "mode": "custom"
    }
  },
  "description": "recorded for state_test.go",
  "id": "0RL01M4R2KA67FYP2SD5EMQBQH75M",
  "mode": "active",
  "name": "tf-acc-test-state",
  "priority": 1,
  "scope": {
    "deviceGroups": {
      "deviceGroups": [],
      "isAny": true
    },
    "locations": {
      "isAny": false,
      "locations": [
        "DE",
        "US"
      ]
    },
    "privateIps": {
      "isAny": true,
      "privateIps": []
    },
    "publicIps": {
      "isAny": true,
      "publicIps": []
    },
    "users": {
      "isAny": true,
      "userGroups": [],
      "users": []
    }
  }
}`

func decodeResponse(t *testing.T) Response {
	t.Helper()
	var api Response
	if err := json.Unmarshal([]byte(recordedResponse), &api); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	return api
}

// nested walks a dotted path of object attributes under controls.
func nested(t *testing.T, controls gen.ControlsValue, path ...string) map[string]attr.Value {
	t.Helper()
	ctx := context.Background()

	obj, d := controls.ToObjectValue(ctx)
	if d.HasError() {
		t.Fatalf("controls to object: %v", d.Errors())
	}
	attrs := obj.Attributes()
	for i, p := range path {
		v, ok := attrs[p]
		if !ok {
			t.Fatalf("%v: %s is not an attribute", path[:i+1], p)
		}
		valuable, ok := v.(basetypes.ObjectValuable)
		if !ok {
			t.Fatalf("%v is %T, not an object", path[:i+1], v)
		}
		o, d := valuable.ToObjectValue(ctx)
		if d.HasError() {
			t.Fatalf("%v to object: %v", path[:i+1], d.Errors())
		}
		attrs = o.Attributes()
	}
	return attrs
}

func TestStateFromAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	m := StateFromAPI(ctx, decodeResponse(t), gen.CustomizationRuleModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}

	if got := m.Id.ValueString(); got != "0RL01M4R2KA67FYP2SD5EMQBQH75M" {
		t.Errorf("id = %q", got)
	}
	if got := m.Name.ValueString(); got != "tf-acc-test-state" {
		t.Errorf("name = %q", got)
	}
	if got := m.Mode.ValueString(); got != "active" {
		t.Errorf("mode = %q", got)
	}
	if got := m.Description.ValueString(); got != "recorded for state_test.go" {
		t.Errorf("description = %q", got)
	}

	if m.Controls.IsNull() || m.Controls.IsUnknown() {
		t.Fatal("controls is null: the response carries six of them")
	}

	// A control with one attribute.
	if got := nested(t, m.Controls, "incognito")["action"]; !got.Equal(types.StringValue("block")) {
		t.Errorf("incognito.action = %v", got)
	}

	// An attribute whose wire name is camelCase.
	home := nested(t, m.Controls, "home_page")
	if got := home["custom_url"]; !got.Equal(types.StringValue("https://intranet.example.com")) {
		t.Errorf("home_page.custom_url = %v", got)
	}
	if got := home["show_home_page_button"]; !got.Equal(types.BoolValue(true)) {
		t.Errorf("home_page.show_home_page_button = %v", got)
	}

	// The API filled this in; the request never sent it.
	if got := home["recommended"]; !got.Equal(types.BoolValue(false)) {
		t.Errorf("home_page.recommended = %v, want false from the server", got)
	}

	// Three levels down, through a Go keyword.
	steps := nested(t, m.Controls, "onboarding_wizard", "steps")
	if got := nested(t, m.Controls, "onboarding_wizard", "steps", "import")["enabled"]; !got.Equal(types.BoolValue(false)) {
		t.Errorf("onboarding_wizard.steps.import.enabled = %v", got)
	}
	if got := nested(t, m.Controls, "onboarding_wizard", "steps", "welcome")["title"]; !got.Equal(types.StringValue("Welcome")) {
		t.Errorf("onboarding_wizard.steps.welcome.title = %v", got)
	}
	if len(steps) != 8 {
		t.Errorf("steps has %d attributes, want 8", len(steps))
	}

	// falsebooleans.go: absent from the response, false in state.
	ind := nested(t, m.Controls, "internal_network_detection")
	if got := ind["agent_detection"]; !got.Equal(types.BoolValue(false)) {
		t.Errorf("internal_network_detection.agent_detection = %v, want false restored at decode", got)
	}

	// A list of objects.
	exts, ok := nested(t, m.Controls, "extension_force_install")["extensions"].(basetypes.ListValue)
	if !ok {
		t.Fatal("extension_force_install.extensions is not a list")
	}
	if len(exts.Elements()) != 1 {
		t.Fatalf("extensions has %d entries, want 1", len(exts.Elements()))
	}

	// Scope comes back through the shared conversion.
	scopeObj, d := m.Scope.ToObjectValue(ctx)
	if d.HasError() {
		t.Fatalf("scope to object: %v", d.Errors())
	}
	locations, ok := scopeObj.Attributes()["locations"].(basetypes.ObjectValuable)
	if !ok {
		t.Fatal("scope.locations is not an object")
	}
	lo, _ := locations.ToObjectValue(ctx)
	set, ok := lo.Attributes()["locations"].(basetypes.SetValue)
	if !ok {
		t.Fatal("scope.locations.locations is not a set")
	}
	if len(set.Elements()) != 2 {
		t.Errorf("scope.locations.locations has %d entries, want 2", len(set.Elements()))
	}
}

// An attribute the API owns is assigned unconditionally, so a stale value in
// current is replaced rather than preserved. Without that, drift is invisible.
func TestStateFromAPIOverwritesDrift(t *testing.T) {
	t.Parallel()

	current := gen.CustomizationRuleModel{
		Name:        types.StringValue("stale"),
		Mode:        types.StringValue("disabled"),
		Description: types.StringValue("stale"),
	}

	var diags diag.Diagnostics
	m := StateFromAPI(context.Background(), decodeResponse(t), current, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}

	if got := m.Name.ValueString(); got != "tf-acc-test-state" {
		t.Errorf("name = %q: a stale value survived", got)
	}
	if got := m.Mode.ValueString(); got != "active" {
		t.Errorf("mode = %q: a stale value survived", got)
	}
	if got := m.Description.ValueString(); got != "recorded for state_test.go" {
		t.Errorf("description = %q: a stale value survived", got)
	}
}

// The API returns an unset description as "", which must become null or an
// unconfigured description plans as a change on every run.
func TestStateFromAPIEmptyDescriptionIsNull(t *testing.T) {
	t.Parallel()

	api := decodeResponse(t)
	empty := ""
	api.Description = &empty

	var diags diag.Diagnostics
	m := StateFromAPI(context.Background(), api, gen.CustomizationRuleModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}
	if !m.Description.IsNull() {
		t.Errorf("description = %v, want null", m.Description)
	}
}

// A response with no controls leaves the attribute null rather than an object
// of 39 nulls.
func TestStateFromAPINoControls(t *testing.T) {
	t.Parallel()

	api := decodeResponse(t)
	api.Controls = nil

	var diags diag.Diagnostics
	m := StateFromAPI(context.Background(), api, gen.CustomizationRuleModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}
	if !m.Controls.IsNull() {
		t.Errorf("controls = %v, want null", m.Controls)
	}
}

// The data source has no prior state to fold into, and its generated model is
// a different Go type from the resource's.
func TestDataSourceStateFromAPI(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	m := DataSourceStateFromAPI(context.Background(), decodeResponse(t), &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}
	if got := m.Name.ValueString(); got != "tf-acc-test-state" {
		t.Errorf("name = %q", got)
	}
	if m.Controls.IsNull() {
		t.Error("controls is null")
	}
	if m.Scope.IsNull() {
		t.Error("scope is null")
	}
}

// The server fills in darkModeLogo on tenants with the feature, even when the request left it out.
func TestStateFromAPIDarkModeLogo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var api Response
	raw := `{"id": "0RL01", "name": "logo", "mode": "active", "controls": {"companyLogo": {"mode": "setCompanyLogo", "companyLogoId": "logo.png", "darkModeLogo": {"mode": "uploadDarkLogo", "companyLogoId": "dark.png"}}}}`
	if err := json.Unmarshal([]byte(raw), &api); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	var diags diag.Diagnostics
	m := StateFromAPI(ctx, api, gen.CustomizationRuleModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}

	logo := nested(t, m.Controls, "company_logo")
	dark, ok := logo["dark_mode_logo"].(types.Object)
	if !ok || dark.IsNull() {
		t.Fatalf("company_logo.dark_mode_logo = %v, want the object the API returned", logo["dark_mode_logo"])
	}
	if got := dark.Attributes()["mode"]; !got.Equal(types.StringValue("uploadDarkLogo")) {
		t.Errorf("dark_mode_logo.mode = %v", got)
	}
	if got := dark.Attributes()["company_logo_id"]; !got.Equal(types.StringValue("dark.png")) {
		t.Errorf("dark_mode_logo.company_logo_id = %v", got)
	}
}
