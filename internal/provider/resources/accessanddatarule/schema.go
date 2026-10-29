// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.AccessAndDataRuleResourceSchema(ctx)

	// The server never fills these in, so Computed would mean they can never be
	// cleared. What it does fill in keeps Computed — see schema_test.go.
	core.Optional(&s,
		"description",
		"authentication_state",
		"applications.tenant_conditions",
		"access.address_bar_label",
		"access.authentication_duration_minutes",
		"access.custom_dialog_text",
		"access.custom_label",
		"access.enforce_redirect",
		"access.enforce_redirect_dialog_text",
		"access.open_in_prisma_browser",
		"access.webpage_frame",
	)

	// Each of these would not match the configuration after apply. The API
	// stores these "", [] and false values as unset; description is the
	// exception, returned as "" whether sent "" or omitted, and read into state
	// as null. Measured on staging.
	core.RejectEmpty(&s,
		"description",
		"access.custom_label.name",
		"access.webpage_frame.text",
		"access.custom_dialog_text.description",
		"access.enforce_redirect_dialog_text.description",
		"access.open_in_prisma_browser.custom_dialog_text.description",
		"data_controls.clipboard.data_in.custom_dialog_text.description",
		"data_controls.clipboard.data_out.custom_dialog_text.description",
		"data_controls.file_protection.file_download.custom_dialog_text.description",
		"data_controls.file_protection.file_upload.custom_dialog_text.description",
		"data_controls.gen_aiprompt.custom_dialog_text.description",
		"data_controls.live_page_scanning.custom_dialog_text.description",
		"data_controls.malicious_file_protection.custom_dialog_text.description",
		"data_controls.print.custom_dialog_text.description",
		"data_controls.read_only_webpage.custom_dialog_text.description",
		"data_controls.typing_guard.custom_dialog_text.description",
		"data_controls.screenshot.allowed_application_ids",
		"login_controls.form_login.custom_dialog_text.description",
		"login_controls.idp_login.custom_dialog_text.description",
		"login_controls.passkey_login.custom_dialog_text.description",
		"login_controls.social_login.custom_dialog_text.description",
		"login_controls.form_login.domains",
		"login_controls.social_login.providers",
		"login_controls.social_login.google_allowed_domains",
	)
	core.RejectFalse(&s,
		"data_controls.file_protection.file_download.before_download.mfa_required",
		"data_controls.file_protection.file_upload.before_upload.mfa_required",
		"login_controls.form_login.mfa_required",
		"login_controls.form_login.account_protection",
		"login_controls.form_login.shared_account_protection",
		"login_controls.passkey_login.mfa_required",
		"login_controls.social_login.mfa_required",
		"tracking.data_snippet",
		"tracking.evidence_storage",
	)

	// A standard rule fills in false when omitted; a pre-login rule leaves it
	// absent. The generated default of false breaks the pre-login case.
	core.NoDefault(&s, "access.mfa_required")

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}
