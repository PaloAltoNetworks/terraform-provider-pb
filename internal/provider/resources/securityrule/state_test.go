// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/datasource_security_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_security_rule"
)

// A real GET, kept verbatim so decoding is exercised too. metadata and priority
// are dropped because both are ignored in generator_config.yml.
//
// Note what the API added that the request did not send: allowSaveAsPdf on
// allowedPrinters, and maxSessionDuration and onBrowserClosed on sessionRefresh.
const recordedResponse = `{
  "id": "0RL01M4E6CV3X8V1RHFNN12N6B7W6",
  "name": "tf-acc-test-state-fixture",
  "description": "recorded for state_test",
  "mode": "active",
  "scope": {
    "users": {
      "isAny": true,
      "users": [],
      "userGroups": []
    },
    "deviceGroups": {
      "isAny": true,
      "deviceGroups": []
    },
    "publicIps": {
      "isAny": true,
      "publicIps": []
    },
    "privateIps": {
      "isAny": true,
      "privateIps": []
    },
    "locations": {
      "isAny": true,
      "locations": []
    }
  },
  "controls": {
    "cast": {
      "action": "block"
    },
    "browserLock": {
      "action": "enable",
      "idleTimeoutMinutes": 15
    },
    "sessionRefresh": {
      "action": "enable",
      "maxSessionDuration": "7days",
      "onBrowserClosed": false
    },
    "allowedPrinters": {
      "action": "allowSpecific",
      "allowedPrinters": [
        "HP LaserJet"
      ],
      "allowSaveAsPdf": true
    },
    "cookies": {
      "action": "block"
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

func fatalOn(t *testing.T, diags diag.Diagnostics) {
	t.Helper()
	if diags.HasError() {
		t.Fatalf("diagnostics: %v", diags.Errors())
	}
}

func TestStateFromAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	state := StateFromAPI(ctx, decodeResponse(t), gen.SecurityRuleModel{}, &diags)
	fatalOn(t, diags)

	if got, want := state.Id.ValueString(), "0RL01M4E6CV3X8V1RHFNN12N6B7W6"; got != want {
		t.Errorf("id = %q, want %q", got, want)
	}
	if got, want := state.Name.ValueString(), "tf-acc-test-state-fixture"; got != want {
		t.Errorf("name = %q, want %q", got, want)
	}
	if got, want := state.Mode.ValueString(), "active"; got != want {
		t.Errorf("mode = %q, want %q", got, want)
	}
	if got, want := state.Description.ValueString(), "recorded for state_test"; got != want {
		t.Errorf("description = %q, want %q", got, want)
	}
	if state.Scope.IsNull() {
		t.Error("scope is null, want the response scope")
	}
	if state.Controls.IsNull() {
		t.Fatal("controls is null, want the five the response carries")
	}
}

// The API returns "" for an unset description. Mapped straight through, an
// unconfigured description would plan as a change to "" every run.
func TestStateFromAPIEmptyDescriptionIsNull(t *testing.T) {
	t.Parallel()

	empty := ""
	var diags diag.Diagnostics
	state := StateFromAPI(context.Background(),
		Response{Id: "x", Name: "n", Mode: "disabled", Description: &empty},
		gen.SecurityRuleModel{}, &diags)
	fatalOn(t, diags)

	if !state.Description.IsNull() {
		t.Errorf("description = %v, want null", state.Description)
	}
}

// A rule with no controls at all. The whole block must read as null rather
// than an object of 61 nulls — NewControlsValue rejects a null object's
// (empty) attribute map, so this is the path that breaks first.
func TestStateFromAPINilControls(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	state := StateFromAPI(context.Background(),
		Response{Id: "x", Name: "n", Mode: "disabled"}, gen.SecurityRuleModel{}, &diags)
	fatalOn(t, diags)

	if !state.Controls.IsNull() {
		t.Errorf("controls = %v, want null", state.Controls)
	}
}

// Every control the response carries reaches state, and the ones it omits stay
// null. Reflection does the mapping, so this is really asserting the tfsdk tags.
func TestStateFromAPIControls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	state := StateFromAPI(ctx, decodeResponse(t), gen.SecurityRuleModel{}, &diags)
	fatalOn(t, diags)

	controls, d := state.Controls.ToObjectValue(ctx)
	fatalOn(t, d)
	attrs := controls.Attributes()

	for _, name := range []string{"cast", "browser_lock", "session_refresh", "allowed_printers", "cookies"} {
		if v, ok := attrs[name]; !ok || v.IsNull() {
			t.Errorf("controls.%s is null, want the value the response carried", name)
		}
	}
	for _, name := range []string{"popups", "web_usb_api", "pdfium"} {
		if v, ok := attrs[name]; !ok || !v.IsNull() {
			t.Errorf("controls.%s = %v, want null: the response did not carry it", name, v)
		}
	}
}

// The API fills these in; the practitioner never sent them. They have to reach
// state or the apply fails its consistency check.
func TestStateFromAPIKeepsServerFilledValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	state := StateFromAPI(ctx, decodeResponse(t), gen.SecurityRuleModel{}, &diags)
	fatalOn(t, diags)

	controls, d := state.Controls.ToObjectValue(ctx)
	fatalOn(t, d)

	if got := nested(t, ctx, controls, "allowed_printers")["allow_save_as_pdf"]; got.IsNull() {
		t.Error("allowed_printers.allow_save_as_pdf is null, want the true the API filled in")
	}
	if got := nested(t, ctx, controls, "session_refresh")["max_session_duration"]; got.IsNull() {
		t.Error("session_refresh.max_session_duration is null, want the 7days the API filled in")
	}
}

// Drift: the API owns these, so they overwrite whatever Terraform held.
func TestStateFromAPIOverwritesStaleValues(t *testing.T) {
	t.Parallel()

	current := gen.SecurityRuleModel{
		Id:   types.StringValue("0RL01M4E6CV3X8V1RHFNN12N6B7W6"),
		Name: types.StringValue("the name terraform last saw"),
		Mode: types.StringValue("disabled"),
	}

	var diags diag.Diagnostics
	state := StateFromAPI(context.Background(), decodeResponse(t), current, &diags)
	fatalOn(t, diags)

	if state.Name.ValueString() == "the name terraform last saw" {
		t.Error("name was kept from state: a rename made outside Terraform would never show as drift")
	}
	if got, want := state.Mode.ValueString(), "active"; got != want {
		t.Errorf("mode = %q, want %q", got, want)
	}
}

// The data source shares the conversions but not the types, so a field added to
// one and forgotten in the other shows up here.
func TestDataSourceStateFromAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var diags diag.Diagnostics
	state := DataSourceStateFromAPI(ctx, decodeResponse(t), &diags)
	fatalOn(t, diags)

	if got, want := state.Name.ValueString(), "tf-acc-test-state-fixture"; got != want {
		t.Errorf("name = %q, want %q", got, want)
	}
	if state.Scope.IsNull() {
		t.Error("scope is null, want the response scope")
	}
	if state.Controls.IsNull() {
		t.Fatal("controls is null, want the five the response carries")
	}

	controls, d := state.Controls.ToObjectValue(ctx)
	fatalOn(t, d)
	if v := controls.Attributes()["cast"]; v == nil || v.IsNull() {
		t.Error("controls.cast is null, want the value the response carried")
	}
}

// nested reads one control out of the controls object. Converting a generated
// value to an object value yields plain basetypes, not the generated per-control
// types, so this asserts to the former.
func nested(t *testing.T, ctx context.Context, parent basetypes.ObjectValue, name string) map[string]attr.Value {
	t.Helper()
	v, ok := parent.Attributes()[name]
	if !ok {
		t.Fatalf("controls has no %s", name)
	}
	o, ok := v.(basetypes.ObjectValuable)
	if !ok {
		t.Fatalf("controls.%s is %T, want an object", name, v)
	}
	obj, d := o.ToObjectValue(ctx)
	fatalOn(t, d)
	return obj.Attributes()
}

var _ = dsgen.SecurityRuleModel{}
