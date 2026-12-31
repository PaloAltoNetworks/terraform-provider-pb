// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_custom_application"
)

// A recorded GET, kept verbatim so the decoding is exercised too. Trimming it to
// the fields the test asserts would hide a json tag that does not match the API.
//
// Captured from staging on 2026-10-20 (the app was deleted right after). It was
// created with category "analytics"; the API stored the catalog's "Analytics".
// metadata, tags and type are not in the schema and Response ignores them.
const recordedResponse = `{
  "category": "Analytics",
  "classification": "Sanctioned",
  "description": "Captured for state_test.go",
  "id": "0AP01M5CGDSKA0QNV01SKYWDM92ZY",
  "metadata": {
    "configurationVersion": {
      "id": "0CV01KY5W0978FRQVYW3PZ6JW844W",
      "number": 0,
      "status": "draft"
    },
    "createdBy": "tal-lavi-service-account-nir-kahana-tenant",
    "createdTime": "2026-10-20T11:16:26Z",
    "lastUpdatedBy": "tal-lavi-service-account-nir-kahana-tenant",
    "lastUpdatedTime": "2026-10-20T11:16:26Z"
  },
  "name": "tf-acc-test-capture-221233",
  "tags": [],
  "type": "custom",
  "urls": [
    "*://example.com/*",
    "https://b.test/path/*"
  ]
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
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
}

// emptyModel is a model with every attribute null, as on a first read after
// import, so nothing in it can make an assertion pass by accident.
func emptyModel() gen.CustomApplicationModel {
	return gen.CustomApplicationModel{
		Category:       types.StringNull(),
		Classification: types.StringNull(),
		Description:    types.StringNull(),
		IconId:         types.StringNull(),
		Id:             types.StringNull(),
		Name:           types.StringNull(),
		Urls:           types.ListNull(types.StringType),
	}
}

func TestStateFromAPI(t *testing.T) {
	t.Parallel()

	var diags diag.Diagnostics
	got := StateFromAPI(context.Background(), decodeResponse(t), emptyModel(), &diags)
	fatalOn(t, diags)

	checks := map[string]struct{ got, want attr.Value }{
		"id":             {got.Id, types.StringValue("0AP01M5CGDSKA0QNV01SKYWDM92ZY")},
		"name":           {got.Name, types.StringValue("tf-acc-test-capture-221233")},
		"description":    {got.Description, types.StringValue("Captured for state_test.go")},
		"classification": {got.Classification, types.StringValue("Sanctioned")},
		"category":       {got.Category, types.StringValue("Analytics")},
		"icon_id":        {got.IconId, types.StringNull()},
		// A plain list of strings, in the order written. Both urls are already in
		// the server's stored form, so they read back unchanged.
		"urls": {got.Urls, types.ListValueMust(types.StringType, []attr.Value{
			types.StringValue("*://example.com/*"),
			types.StringValue("https://b.test/path/*"),
		})},
	}
	for name, c := range checks {
		if !c.got.Equal(c.want) {
			t.Errorf("%s = %v, want %v", name, c.got, c.want)
		}
	}
}

// "" and an absent description are the same thing, and both read as "". The
// schema Default plans "" for an unconfigured description, and a configured ""
// plans the same, so state must hold "" for the apply and the refresh to agree
// with the plan. Folding "" to null failed a configured "" with "Provider
// produced inconsistent result after apply".
func TestStateFromAPIDescription(t *testing.T) {
	t.Parallel()

	empty, text := "", "some text"
	tests := []struct {
		name string
		api  *string
		want types.String
	}{
		{"cleared with an empty string", &empty, types.StringValue("")},
		{"absent, as on create without one", nil, types.StringValue("")},
		{"text", &text, types.StringValue("some text")},
	}
	// The current value must not matter: the response always wins.
	currents := map[string]types.String{
		"prior state null":  types.StringNull(),
		"planned empty":     types.StringValue(""),
		"planned some text": types.StringValue("some text"),
		"unknown":           types.StringUnknown(),
	}

	for _, tt := range tests {
		for currentName, current := range currents {
			t.Run(tt.name+"/"+currentName, func(t *testing.T) {
				t.Parallel()

				api := decodeResponse(t)
				api.Description = tt.api
				model := emptyModel()
				model.Description = current

				var diags diag.Diagnostics
				got := StateFromAPI(context.Background(), api, model, &diags)
				fatalOn(t, diags)

				if !got.Description.Equal(tt.want) {
					t.Errorf("description = %v, want %v", got.Description, tt.want)
				}
			})
		}
	}
}

// An attribute the API owns must be taken from the response even when current
// holds something different, or genuine drift is invisible.
func TestStateFromAPIOverwritesDrift(t *testing.T) {
	t.Parallel()

	current := emptyModel()
	current.Name = types.StringValue("stale-name")
	current.Description = types.StringValue("stale description")
	current.Classification = types.StringValue("Tolerated")
	current.Category = types.StringValue("Business")
	current.Urls = types.ListValueMust(types.StringType, []attr.Value{types.StringValue("*://stale.test/*")})

	var diags diag.Diagnostics
	got := StateFromAPI(context.Background(), decodeResponse(t), current, &diags)
	fatalOn(t, diags)

	if got.Name.ValueString() != "tf-acc-test-capture-221233" {
		t.Errorf("name = %q: the response must win over prior state", got.Name.ValueString())
	}
	if got.Description.ValueString() != "Captured for state_test.go" {
		t.Errorf("description = %q: the response must win over prior state", got.Description.ValueString())
	}
	if got.Classification.ValueString() != "Sanctioned" {
		t.Errorf("classification = %q: the response must win over prior state", got.Classification.ValueString())
	}
	// Business and Analytics differ beyond case, so this is real drift.
	if got.Category.ValueString() != "Analytics" {
		t.Errorf("category = %q: a genuinely different category must come from the response", got.Category.ValueString())
	}
	if len(got.Urls.Elements()) != 2 {
		t.Errorf("urls = %v: the response must win over prior state", got.Urls)
	}
}

// The API returns null for an icon never set and "" for one removed; both mean no icon.
func TestStateFromAPIIconId(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		json string
		want types.String
	}{
		{"never set", `{"id": "a", "iconId": null}`, types.StringNull()},
		{"removed", `{"id": "a", "iconId": ""}`, types.StringNull()},
		{"absent", `{"id": "a"}`, types.StringNull()},
		{"set", `{"id": "a", "iconId": "icon-123"}`, types.StringValue("icon-123")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var api Response
			if err := json.Unmarshal([]byte(tt.json), &api); err != nil {
				t.Fatalf("decoding response: %v", err)
			}
			var diags diag.Diagnostics
			got := StateFromAPI(context.Background(), api, emptyModel(), &diags)
			fatalOn(t, diags)
			if !got.IconId.Equal(tt.want) {
				t.Errorf("icon_id = %v, want %v", got.IconId, tt.want)
			}
		})
	}
}

// The API matches category against the catalog ignoring case and stores the
// catalog's spelling. The configured spelling must survive, or the apply fails
// with "Provider produced inconsistent result after apply".
func TestCategoryState(t *testing.T) {
	t.Parallel()

	analytics := "Analytics"
	tests := []struct {
		name    string
		api     *string
		current types.String
		want    types.String
	}{
		{"configured in a different case", &analytics, types.StringValue("analytics"), types.StringValue("analytics")},
		{"configured in the catalog's case", &analytics, types.StringValue("Analytics"), types.StringValue("Analytics")},
		{"genuinely different", &analytics, types.StringValue("Business"), types.StringValue("Analytics")},
		{"not configured", &analytics, types.StringNull(), types.StringValue("Analytics")},
		{"unknown in the plan", &analytics, types.StringUnknown(), types.StringValue("Analytics")},
		{"not returned", nil, types.StringValue("analytics"), types.StringNull()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := categoryState(tt.api, tt.current); !got.Equal(tt.want) {
				t.Errorf("categoryState = %v, want %v", got, tt.want)
			}
		})
	}
}
