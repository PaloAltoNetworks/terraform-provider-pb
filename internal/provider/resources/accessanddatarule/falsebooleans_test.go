// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"encoding/json"
	"testing"
)

// Through json.Unmarshal on purpose: a Go literal never calls UnmarshalJSON.
func TestTrackingFalseRestoredOnAStandardRule(t *testing.T) {
	t.Parallel()

	var r Response
	if err := json.Unmarshal([]byte(`{"id":"r1","tracking":{"logLevel":"off","sessionRecording":false}}`), &r); err != nil {
		t.Fatalf("unmarshal: %s", err)
	}
	if r.Tracking == nil || r.Tracking.DataSnippet == nil || *r.Tracking.DataSnippet {
		t.Errorf("data_snippet = %v, want false", r.Tracking.DataSnippet)
	}
	if r.Tracking.EvidenceStorage == nil || *r.Tracking.EvidenceStorage {
		t.Errorf("evidence_storage = %v, want false", r.Tracking.EvidenceStorage)
	}
}

// A pre-login rule rejects dataSnippet and evidenceStorage even as false, so
// they must stay null in state or generated configuration can never apply.
func TestTrackingFalseNotRestoredOnAPreloginRule(t *testing.T) {
	t.Parallel()

	var r Response
	body := `{"id":"r1","authenticationState":"unauthenticated","tracking":{"logLevel":"off","sessionRecording":false}}`
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("unmarshal: %s", err)
	}
	if r.Tracking == nil {
		t.Fatal("tracking is nil")
	}
	if r.Tracking.DataSnippet != nil {
		t.Errorf("data_snippet = %v, want nil", *r.Tracking.DataSnippet)
	}
	if r.Tracking.EvidenceStorage != nil {
		t.Errorf("evidence_storage = %v, want nil", *r.Tracking.EvidenceStorage)
	}
	if r.Tracking.LogLevel != "off" || r.Id != "r1" {
		t.Errorf("the rest of the response did not decode: id=%q log_level=%q", r.Id, r.Tracking.LogLevel)
	}
}
