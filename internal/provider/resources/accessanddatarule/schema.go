// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.AccessAndDataRuleResourceSchema(ctx)

	// The server never fills these in, or returns them only when sent, so Computed
	// would mean they can never be cleared. What it does fill in keeps Computed —
	// see schema_test.go.
	core.Optional(&s,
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
	)

	// The GET returns "" for both an unset description and "", and state maps "" to null, so "" could never
	// apply. TW-61036: the API should return it as sent.
	description, ok := s.Attributes["description"].(schema.StringAttribute)
	if !ok {
		panic("schema override: description is not a string attribute")
	}
	description.Validators = append(description.Validators, stringvalidator.LengthAtLeast(1))
	s.Attributes["description"] = description

	// The GET leaves out text = "", so "" could never apply. TW-61037: the API should reject "".
	access, ok := s.Attributes["access"].(schema.SingleNestedAttribute)
	if !ok {
		panic("schema override: access is not a single nested attribute")
	}
	frame, ok := access.Attributes["webpage_frame"].(schema.SingleNestedAttribute)
	if !ok {
		panic("schema override: access.webpage_frame is not a single nested attribute")
	}
	text, ok := frame.Attributes["text"].(schema.StringAttribute)
	if !ok {
		panic("schema override: access.webpage_frame.text is not a string attribute")
	}
	text.Validators = append(text.Validators, stringvalidator.LengthAtLeast(1))
	frame.Attributes["text"] = text
	access.Attributes["webpage_frame"] = frame
	s.Attributes["access"] = access

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}
