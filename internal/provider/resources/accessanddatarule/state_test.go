// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// A recorded GET, kept verbatim so the decoding is exercised too. Trimming it to
// the fields the test asserts would hide a json tag that does not match the API.
//
// TODO: replace with a real response captured from the API.
const recordedResponse = `{
  "id": "0RL01M43NC2EJENMY9H1RT7ZKEPQ2",
  "name": "tf-dev-access-state-test",
  "priority": 1,
  "description": "Hand-created to exercise StateFromAPI access mapping",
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
  "applications": {
    "saas": {
      "accessMode": "any"
    },
    "private": {
      "accessMode": "none"
    },
    "nonWeb": {
      "accessMode": "none"
    },
    "localDesktop": {
      "accessMode": "none"
    },
    "applicationGroups": {
      "accessMode": "none"
    }
  },
  "access": {
    "action": "allow",
    "mfaRequired": true,
    "authenticationDurationMinutes": "60",
    "openInPrismaBrowser": {
      "redirectToPrismaBrowser": true,
      "autoRedirectToPrismaBrowser": false,
      "customDialogText": {
        "title": "Open in Prisma Browser",
        "description": "This site must be opened in Prisma Browser.",
        "externalLink": {
          "label": "Learn more",
          "url": "https://example.com/help"
        }
      }
    },
    "addressBarLabel": "custom",
    "customLabel": {
      "name": "TF Test",
      "color": "#0094FF",
      "icon": "Policy"
    },
    "webpageFrame": {
      "color": "#F01370",
      "text": "Regulated environment"
    }
  },
  "tracking": {
    "logLevel": "off",
    "sessionRecording": false
  },
  "metadata": {
    "configurationVersion": {
      "id": "0CV01KY5W0978FRQVYW3PZ6JW844W",
      "status": "draft",
      "number": 0
    },
    "createdBy": "nir-sa-staging-nir-kahana@1928817087.iam.panserviceaccount.com",
    "createdTime": "2026-10-04T14:34:01Z",
    "lastUpdatedBy": "nir-sa-staging-nir-kahana@1928817087.iam.panserviceaccount.com",
    "lastUpdatedTime": "2026-10-04T14:34:01Z"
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

	var diags diag.Diagnostics
	got := StateFromAPI(context.Background(), decodeResponse(t), gen.AccessAndDataRuleModel{}, &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if got.Id.ValueString() != "0RL01M43NC2EJENMY9H1RT7ZKEPQ2" {
		t.Errorf("id = %q, want 00000000000", got.Id.ValueString())
	}

	if got.Access.Action.ValueString() != "allow" {
		t.Errorf("access = %q, want allow", got.Access.Action.ValueString())
	}

	prisma := got.Access.OpenInPrismaBrowser.Attributes()
	want := types.BoolValue(true)

	if !prisma["redirect_to_prisma_browser"].Equal(want) {
		t.Errorf("redirect_to_prisma_browser = %v, want %v",
			prisma["redirect_to_prisma_browser"], want)
	}

}
