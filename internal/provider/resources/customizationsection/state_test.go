// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// A real GET, kept verbatim: trimming it would hide a mismatched json tag.
const recordedResponse = `{
  "id": "0SR01M4TJSXPR2T5XRKJ6K1GZ4V0Y",
  "name": "tf-acc-test-2322576171224031218",
  "priority": 1,
  "metadata": {
    "createdTime": "2026-10-13T12:11:41Z",
    "lastUpdatedTime": "2026-10-13T12:11:41Z",
    "createdBy": "nir-sa-staging-nir-kahana@1928817087.iam.panserviceaccount.com",
    "lastUpdatedBy": "nir-sa-staging-nir-kahana@1928817087.iam.panserviceaccount.com",
    "configurationVersion": {"id": "0CV01KY5W0978FRQVYW3PZ6JW844W", "status": "draft", "number": 0}
  }
}`

func decodeResponse(t *testing.T) Response {
	t.Helper()
	var out Response
	if err := json.Unmarshal([]byte(recordedResponse), &out); err != nil {
		t.Fatalf("decoding recorded response: %v", err)
	}
	return out
}

func TestStateFromAPI(t *testing.T) {
	t.Parallel()

	api := decodeResponse(t)
	var diags diag.Diagnostics
	got := StateFromAPI(context.Background(), api, nil, Model{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}

	if want := "0SR01M4TJSXPR2T5XRKJ6K1GZ4V0Y"; got.Id.ValueString() != want {
		t.Errorf("id: got %q, want %q", got.Id.ValueString(), want)
	}
	if want := "tf-acc-test-2322576171224031218"; got.Name.ValueString() != want {
		t.Errorf("name: got %q, want %q", got.Name.ValueString(), want)
	}
}

// A rename made outside Terraform must surface as drift.
func TestStateFromAPIOverwritesStaleValues(t *testing.T) {
	t.Parallel()

	current := Model{
		Id:   types.StringValue("0SR01M4TJSXPR2T5XRKJ6K1GZ4V0Y"),
		Name: types.StringValue("the name terraform last saw"),
	}

	var diags diag.Diagnostics
	got := StateFromAPI(context.Background(), decodeResponse(t), nil, current, &diags)

	if got.Name.ValueString() == "the name terraform last saw" {
		t.Error("name was kept from state: a rename made outside Terraform would never show as drift")
	}
}

// A listed rule keeps its label; an unlisted one is out-of-band, goes last
// whatever its live position, and shows the API's name.
func TestStateFromAPIItems(t *testing.T) {
	t.Parallel()

	current := Model{Items: []ItemModel{
		{Id: types.StringValue("0RLa"), Name: types.StringValue("label a")},
		{Id: types.StringValue("0RLb"), Name: types.StringValue("label b")},
	}}
	live := []PolicyItem{
		{Type: "Rule", Id: "0RLoob", Name: "created in the dashboard"},
		{Type: "Rule", Id: "0RLb", Name: "real b"},
		{Type: "Rule", Id: "0RLa", Name: "real a"},
	}

	var diags diag.Diagnostics
	got := StateFromAPI(context.Background(), decodeResponse(t), live, current, &diags)

	want := []ItemModel{
		{Id: types.StringValue("0RLb"), Name: types.StringValue("label b")},
		{Id: types.StringValue("0RLa"), Name: types.StringValue("label a")},
		{Id: types.StringValue("0RLoob"), Name: types.StringValue("created in the dashboard")},
	}
	if len(got.Items) != len(want) {
		t.Fatalf("items: got %d, want %d: %+v", len(got.Items), len(want), got.Items)
	}
	for i := range want {
		if !got.Items[i].Id.Equal(want[i].Id) || !got.Items[i].Name.Equal(want[i].Name) {
			t.Errorf("items[%d]: got %s %s, want %s %s", i, got.Items[i].Id, got.Items[i].Name, want[i].Id, want[i].Name)
		}
	}
}
