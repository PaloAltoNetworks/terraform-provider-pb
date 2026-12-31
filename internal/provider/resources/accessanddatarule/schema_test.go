// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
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
// deleted override line fails here rather than in a plan.
func TestOptionalOverrides(t *testing.T) {
	t.Parallel()
	s := Schema(context.Background())

	// The server never fills these in, or returns them only when sent, so
	// Computed would mean they can never be cleared.
	notComputed := []string{
		"description",
		"dlp",
		"applications.tenant_conditions",
		"access.address_bar_label",
		"access.authentication_duration_minutes",
		"access.custom_dialog_text",
		"access.custom_label",
		"access.enforce_redirect",
		"access.enforce_redirect_dialog_text",
		"access.open_in_prisma_browser",
		"access.webpage_frame",

		"access.custom_dialog_text.description",
		"access.custom_dialog_text.external_link",

		"access.custom_label.name",

		"access.enforce_redirect_dialog_text.description",
		"access.enforce_redirect_dialog_text.external_link",

		"access.open_in_prisma_browser.custom_dialog_text",
		"access.open_in_prisma_browser.custom_dialog_text.description",
		"access.open_in_prisma_browser.custom_dialog_text.external_link",

		"access.user_prompt.duration_minutes",

		"access.webpage_frame.text",

		"applications.application_groups.specific",

		"applications.local_desktop.specific",

		"applications.non_web.specific",

		"applications.private.specific",

		"applications.tenant_conditions.apps",
		"applications.tenant_conditions.aws",
		"applications.tenant_conditions.claudeai",
		"applications.tenant_conditions.google_cloud_console",
		"applications.tenant_conditions.microsoft365.resource_hosts",
		"applications.tenant_conditions.openai",

		"data_controls.clipboard.data_in.custom_dialog_text",
		"data_controls.clipboard.data_in.user_prompt",
		"data_controls.clipboard.data_out.custom_dialog_text",
		"data_controls.clipboard.data_out.user_prompt",

		"data_controls.custom_http_header.custom_header_name",
		"data_controls.custom_http_header.custom_header_value",

		"data_controls.file_protection.file_download",
		"data_controls.file_protection.file_download.before_download",
		"data_controls.file_protection.file_download.cloud_storage_provider",
		"data_controls.file_protection.file_download.custom_dialog_text",
		"data_controls.file_protection.file_download.custom_dialog_text.description",
		"data_controls.file_protection.file_download.custom_dialog_text.external_link",
		"data_controls.file_protection.file_download.file_mip_label_filter",
		"data_controls.file_protection.file_download.file_sha256filter",
		"data_controls.file_protection.file_download.file_size_limit",
		"data_controls.file_protection.file_download.file_type_filter",
		"data_controls.file_protection.file_upload",
		"data_controls.file_protection.file_upload.before_upload",
		"data_controls.file_protection.file_upload.custom_dialog_text",
		"data_controls.file_protection.file_upload.custom_dialog_text.description",
		"data_controls.file_protection.file_upload.custom_dialog_text.external_link",
		"data_controls.file_protection.file_upload.file_mip_label_filter",
		"data_controls.file_protection.file_upload.file_sha256filter",
		"data_controls.file_protection.file_upload.file_size_limit",
		"data_controls.file_protection.file_upload.file_type_filter",

		"data_controls.gen_aiprompt.custom_dialog_text",
		"data_controls.gen_aiprompt.custom_dialog_text.description",
		"data_controls.gen_aiprompt.custom_dialog_text.external_link",

		"data_controls.live_page_scanning.clipboard_protection",
		"data_controls.live_page_scanning.custom_dialog_text",
		"data_controls.live_page_scanning.custom_dialog_text.description",

		"data_controls.malicious_file_protection.custom_dialog_text",
		"data_controls.malicious_file_protection.custom_dialog_text.description",
		"data_controls.malicious_file_protection.detection_action",
		"data_controls.malicious_file_protection.provider",
		"data_controls.malicious_file_protection.scan_configuration_id",

		"data_controls.print.custom_dialog_text",
		"data_controls.print.custom_dialog_text.description",
		"data_controls.print.user_prompt",

		"data_controls.prompt_injection_protection.custom_dialog_text",
		"data_controls.prompt_injection_protection.custom_dialog_text.description",
		"data_controls.prompt_injection_protection.custom_dialog_text.external_link",
		"data_controls.prompt_injection_protection.security_profile_name",

		"data_controls.read_only_webpage.allow_login_forms",
		"data_controls.read_only_webpage.custom_dialog_text",
		"data_controls.read_only_webpage.custom_dialog_text.description",

		"data_controls.screenshot.allow_browser_snipping_tool",
		"data_controls.screenshot.allow_specific_screen_share_apps",
		"data_controls.screenshot.allowed_application_ids",
		"data_controls.screenshot.user_prompt.duration_minutes",

		"data_controls.user_agent.additional_component",

		"data_controls.web_user_interaction.selectors.action",
		"data_controls.web_user_interaction.selectors.name",
		"data_controls.web_user_interaction.selectors.selector",

		"login_controls.form_login.custom_dialog_text",
		"login_controls.form_login.custom_dialog_text.description",
		"login_controls.form_login.domains",
		"login_controls.form_login.user_prompt",
		"login_controls.form_login.user_prompt.duration_minutes",

		"login_controls.idp_login.custom_dialog_text",
		"login_controls.idp_login.custom_dialog_text.description",
		"login_controls.idp_login.providers",
		"login_controls.idp_login.user_prompt",
		"login_controls.idp_login.user_prompt.duration_minutes",

		"login_controls.passkey_login.custom_dialog_text",
		"login_controls.passkey_login.custom_dialog_text.description",
		"login_controls.passkey_login.custom_dialog_text.external_link",
		"login_controls.passkey_login.user_prompt",
		"login_controls.passkey_login.user_prompt.duration_minutes",

		"login_controls.social_login.custom_dialog_text",
		"login_controls.social_login.custom_dialog_text.description",
		"login_controls.social_login.google_allowed_domains",
		"login_controls.social_login.providers",
		"login_controls.social_login.user_prompt",
		"login_controls.social_login.user_prompt.duration_minutes",
	}
	for _, p := range notComputed {
		if testkit.Attribute(t, s, p).IsComputed() {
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
		"tracking.data_snippet",
		"tracking.evidence_storage",
		// action=enable with block_on_scan_error omitted reads back false.
		"data_controls.prompt_injection_protection.block_on_scan_error",
		// Omitted from the GET when false, which the decode restores (omitted.go): unset decodes to false too.
		"login_controls.form_login.account_protection",
		"login_controls.form_login.mfa_required",
		"login_controls.form_login.shared_account_protection",
		"login_controls.passkey_login.mfa_required",
		"login_controls.social_login.mfa_required",
	}
	for _, p := range computed {
		if !testkit.Attribute(t, s, p).IsComputed() {
			t.Errorf("%s is not Computed and should be: the server supplies it when omitted", p)
		}
	}
}

func TestDescriptionRejectsEmpty(t *testing.T) {
	ctx := context.Background()
	description, ok := testkit.Attribute(t, Schema(ctx), "description").(schema.StringAttribute)
	if !ok {
		t.Fatal("description is not a string attribute")
	}

	var resp validator.StringResponse
	for _, v := range description.Validators {
		v.ValidateString(ctx, validator.StringRequest{ConfigValue: types.StringValue("")}, &resp)
	}

	if !resp.Diagnostics.HasError() {
		t.Error(`description = "" should be rejected`)
	}
}
