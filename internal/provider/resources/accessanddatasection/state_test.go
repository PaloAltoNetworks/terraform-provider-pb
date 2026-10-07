// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_section"
)

// Shaped from SectionDetailed in apispec.yml, not captured from a tenant.
// Replace it with a real GET once the acceptance tests have run against one —
// a recorded body is what catches a mismatched json tag.
const recordedResponse = `{
  "id": "0SR01M39JXX5K01FQZ9KTW439EGMB",
  "name": "tf-acc-test-327830333913293667",
  "priority": 1,
  "metadata": {
    "createdTime": "2026-09-24T11:31:05Z",
    "lastUpdatedTime": "2026-09-24T11:31:05Z",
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
	got := StateFromAPI(context.Background(), api, gen.AccessAndDataSectionModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}

	if want := "0SR01M39JXX5K01FQZ9KTW439EGMB"; got.Id.ValueString() != want {
		t.Errorf("id: got %q, want %q", got.Id.ValueString(), want)
	}
	if want := "tf-acc-test-327830333913293667"; got.Name.ValueString() != want {
		t.Errorf("name: got %q, want %q", got.Name.ValueString(), want)
	}
	if want := int64(1); got.Priority.ValueInt64() != want {
		t.Errorf("priority: got %d, want %d", got.Priority.ValueInt64(), want)
	}
}

// A rename made outside Terraform must surface as drift.
func TestStateFromAPIOverwritesStaleValues(t *testing.T) {
	t.Parallel()

	current := gen.AccessAndDataSectionModel{
		Id:       types.StringValue("0SR01M39JXX5K01FQZ9KTW439EGMB"),
		Name:     types.StringValue("the name terraform last saw"),
		Priority: types.Int64Value(99),
	}

	var diags diag.Diagnostics
	got := StateFromAPI(context.Background(), decodeResponse(t), current, &diags)

	if got.Name.ValueString() == "the name terraform last saw" {
		t.Error("name was kept from state: a rename made outside Terraform would never show as drift")
	}
	if got.Priority.ValueInt64() != 1 {
		t.Errorf("priority: got %d, want the value the API reported (1)", got.Priority.ValueInt64())
	}
}
