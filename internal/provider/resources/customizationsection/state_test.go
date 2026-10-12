// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_section"
)

// A recorded GET, kept verbatim so the decoding is exercised too. Trimming it to
// the fields the test asserts would hide a json tag that does not match the API.
//
// TODO: replace with a real response captured from the API.
const recordedResponse = `{
  "id": "00000000000",
  "name": "example"
}`

func decodeResponse(t *testing.T) Response {
	t.Helper()
	var api Response
	if err := json.Unmarshal([]byte(recordedResponse), &api); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	return api
}

// TestStateFromAPI covers the response -> state direction.
//
// internal/provider/resources/signinrule/state_test.go is the worked example. The two
// assertions worth copying from it:
//
//   - a write-only attribute survives, because StateFromAPI folds into current
//   - an attribute the API owns is overwritten even when current holds something
//     different, or genuine drift is invisible
func TestStateFromAPI(t *testing.T) {
	t.Parallel()

	t.Fatal("TODO: assert the state StateFromAPI produces, then delete this line")

	var diags diag.Diagnostics
	got := StateFromAPI(context.Background(), decodeResponse(t), gen.CustomizationSectionModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if got.Id.ValueString() != "00000000000" {
		t.Errorf("id = %q, want 00000000000", got.Id.ValueString())
	}
}
