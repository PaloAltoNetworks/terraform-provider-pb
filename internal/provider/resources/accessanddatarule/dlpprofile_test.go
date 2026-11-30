// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"encoding/json"
	"testing"
)

// These go through json.Unmarshal: the fold lives in UnmarshalJSON, which a Go
// literal never calls.

func TestDlpFoldsProfileIntoId(t *testing.T) {
	t.Parallel()

	const body = `{
	  "profile": {"id": "11995009", "name": "Healthcare"},
	  "detectionConfidence": "strict"
	}`

	var got Dlp
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if got.ProfileId == nil {
		t.Fatalf("profileId = nil, want the id from profile")
	}

	if *got.ProfileId != "11995009" {
		t.Errorf("profileId = %q, want 11995009", *got.ProfileId)
	}

	// The rest of the object must still decode.
	if got.DetectionConfidence == nil || *got.DetectionConfidence != "strict" {
		t.Errorf("detectionConfidence = %v, want strict", got.DetectionConfidence)
	}
}

func TestDlpKeepsExplicitProfileId(t *testing.T) {
	t.Parallel()

	const body = `{
	  "profileId": "22000000",
	  "profile": {"id": "11995009", "name": "Healthcare"}
	}`

	var got Dlp
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if got.ProfileId == nil || *got.ProfileId != "22000000" {
		t.Errorf("profileId = %v, want 22000000", got.ProfileId)
	}
}

func TestDlpWithoutProfile(t *testing.T) {
	t.Parallel()

	var got Dlp
	if err := json.Unmarshal([]byte(`{"detectionConfidence": "relaxed"}`), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if got.ProfileId != nil {
		t.Errorf("profileId = %v, want nil: the response linked no profile", *got.ProfileId)
	}
}

// The fold must run when Dlp is nested in a whole rule, not only on its own.
func TestResponseFoldsDlpProfileIntoId(t *testing.T) {
	t.Parallel()

	var got Response
	if err := json.Unmarshal([]byte(`{"id": "r1", "dlp": {"profile": {"id": "11995009", "name": "Healthcare"}}}`), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if got.Dlp == nil || got.Dlp.ProfileId == nil || *got.Dlp.ProfileId != "11995009" {
		t.Errorf("dlp = %+v, want profileId 11995009", got.Dlp)
	}
}
