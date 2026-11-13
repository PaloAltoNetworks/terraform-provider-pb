// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"strings"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// Priority and section change when another rule is inserted or moved. State never holds them, so a
// change in either must not look like a change in the rule.
func TestFingerprintIgnoresWhatStateNeverHolds(t *testing.T) {
	t.Parallel()
	before := responseOf(t, storedRule(""))

	moved := before
	moved.Priority = 7
	sectionID, sectionName := "0SC01", "Engineering"
	moved.Section = &shared.SectionRef{Id: &sectionID, Name: &sectionName}

	if !sameFingerprint(before, moved) {
		t.Error("want a change of priority and section to leave the fingerprint alone")
	}
}

func TestFingerprintSeesWhatStateIsMadeFrom(t *testing.T) {
	t.Parallel()
	before := responseOf(t, storedRule(""))
	const tracking = `"tracking":{"logLevel":"on","shouldLogQueryParams":true}`

	cases := []struct{ name, from, to string }{
		{"tracking", tracking, `"tracking":{"logLevel":"off","sessionRecording":false}`},
		{"access", `"access":{"action":"allow","mfaRequired":false}`, `"access":{"action":"block","mfaRequired":false}`},
		{"mode", `"mode":"active"`, `"mode":"monitor"`},
		{"data controls", tracking, tracking + `,"dataControls":{"clipboard":{` + clipboardIn + `}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			body := storedRule("")
			if !strings.Contains(body, c.from) {
				t.Fatalf("%q is not in the stored rule", c.from)
			}
			changed := responseOf(t, strings.Replace(body, c.from, c.to, 1))

			if sameFingerprint(before, changed) {
				t.Errorf("want a change of %s to change the fingerprint", c.name)
			}
		})
	}
}
