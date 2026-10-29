// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
)

// TestSchema runs the schema lint and, in doing so, the overrides in schema.go —
// core.Optional and friends panic on a path that no longer resolves, so a field
// renamed in the spec fails here rather than silently disabling an override.
//
// No credentials needed: this runs on every pull request.
func TestSchema(t *testing.T) {
	t.Parallel()
	testkit.AssertSchema(t, Schema(context.Background()))
}

// TestOptionalOverrides pins the Computed/not-Computed division in schema.go. A
// regenerated schema that quietly reverts one fails here rather than in a plan.
func TestOptionalOverrides(t *testing.T) {
	t.Parallel()
	s := Schema(context.Background())

	notComputed := []string{
		"description",
		"applications.tenant_conditions",
		"access.address_bar_label",
		"access.authentication_duration_minutes",
		"access.custom_dialog_text",
		"access.custom_label",
		"access.enforce_redirect",
		"access.enforce_redirect_dialog_text",
		"access.open_in_prisma_browser",
		"access.webpage_frame",
		"data_controls.file_protection.file_download.before_download.mfa_required",
		"data_controls.file_protection.file_upload.before_upload.mfa_required",
		"login_controls.form_login.mfa_required",
		"login_controls.form_login.account_protection",
		"login_controls.form_login.shared_account_protection",
		"login_controls.passkey_login.mfa_required",
		"login_controls.social_login.mfa_required",
		"tracking.data_snippet",
		"tracking.evidence_storage",
	}
	for _, p := range notComputed {
		if attrAt(t, s, p).IsComputed() {
			t.Errorf("%s is Computed: nothing server-side assigns it, so it could never be cleared", p)
		}
	}

	// The server does supply these, so Computed is correct and removing it fails
	// the apply with "was null, but now ...".
	computed := []string{
		"access.mfa_required",
		// action=prompt with user_prompt omitted reads back as {mode: "none"}.
		"access.user_prompt",
		"applications.saas",
		"applications.private",
		"applications.non_web",
		"applications.local_desktop",
		"applications.application_groups",
		"tracking.session_recording",
		"tracking.should_log_query_params",
		"tracking.evidence_type",
		"tracking.should_log_gen_ai_prompt",
	}
	for _, p := range computed {
		if !attrAt(t, s, p).IsComputed() {
			t.Errorf("%s is not Computed and should be: the server supplies it when omitted", p)
		}
	}
}

func attrAt(t *testing.T, s schema.Schema, dotted string) schema.Attribute {
	t.Helper()
	parts := strings.Split(dotted, ".")
	attrs := s.Attributes
	for i, p := range parts {
		a, ok := attrs[p]
		if !ok {
			t.Fatalf("%s: no attribute %q", dotted, p)
		}
		if i == len(parts)-1 {
			return a
		}
		nested, ok := a.(schema.SingleNestedAttribute)
		if !ok {
			t.Fatalf("%s: %q is not a single nested attribute", dotted, p)
		}
		attrs = nested.Attributes
	}
	return nil
}
