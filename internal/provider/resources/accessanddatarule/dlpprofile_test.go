// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"encoding/json"
	"testing"
)

// These go through json.Unmarshal: the fold lives in UnmarshalJSON, which a Go
// literal never calls.

func TestDataControlsFoldsDlpProfileIntoId(t *testing.T) {
	t.Parallel()

	const body = `{
	  "dlpProfile": {"id": "11995009", "name": "Healthcare"},
	  "camera": {"action": "block"}
	}`

	var got DataControls
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if got.DlpProfileId == nil {
		t.Fatalf("dlpProfileId = nil, want the id from dlpProfile")
	}

	if *got.DlpProfileId != "11995009" {
		t.Errorf("dlpProfileId = %q, want 11995009", *got.DlpProfileId)
	}

	// The rest of the object must still decode.
	if got.Camera == nil || got.Camera.Action != "block" {
		t.Errorf("camera = %v, want action block", got.Camera)
	}
}

func TestDataControlsKeepsExplicitDlpProfileId(t *testing.T) {
	t.Parallel()

	const body = `{
	  "dlpProfileId": "22000000",
	  "dlpProfile": {"id": "11995009", "name": "Healthcare"}
	}`

	var got DataControls
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if got.DlpProfileId == nil || *got.DlpProfileId != "22000000" {
		t.Errorf("dlpProfileId = %v, want 22000000", got.DlpProfileId)
	}
}

func TestDataControlsWithoutDlpProfile(t *testing.T) {
	t.Parallel()

	var got DataControls
	if err := json.Unmarshal([]byte(`{"camera": {"action": "block"}}`), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if got.DlpProfileId != nil {
		t.Errorf("dlpProfileId = %v, want nil: the response linked no profile", *got.DlpProfileId)
	}
}

// mfaRequired is returned only when true, so an absent field means false.

func TestBeforeFileActionRestoresAbsentMfaRequired(t *testing.T) {
	t.Parallel()

	var got BeforeFileAction
	if err := json.Unmarshal([]byte(`{"userPrompt":{"mode":"adminApproval"}}`), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if got.MfaRequired == nil {
		t.Fatalf("mfaRequired = nil, want false: the plan holds the schema default")
	}

	if *got.MfaRequired {
		t.Errorf("mfaRequired = true, want false")
	}

	if got.UserPrompt == nil || got.UserPrompt.Mode != "adminApproval" {
		t.Errorf("userPrompt = %v, want mode adminApproval", got.UserPrompt)
	}
}

func TestBeforeFileActionKeepsTrueMfaRequired(t *testing.T) {
	t.Parallel()

	var got BeforeFileAction
	if err := json.Unmarshal([]byte(`{"mfaRequired":true}`), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if got.MfaRequired == nil || !*got.MfaRequired {
		t.Errorf("mfaRequired = %v, want true", got.MfaRequired)
	}
}
