// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// Runs offline, before Configure, so nothing here may call the API.
//
// Unknown is never a violation: it may yet resolve to a compliant value. A
// boolean the API reads back as false is never a violation either; only true is.

// AtLeastOneOf has no concept of an absent parent, so it is only safe under the Required applications.
func (r *Resource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		resourcevalidator.AtLeastOneOf(
			path.MatchRoot("applications").AtName("saas"),
			path.MatchRoot("applications").AtName("private"),
			path.MatchRoot("applications").AtName("non_web"),
			path.MatchRoot("applications").AtName("local_desktop"),
			path.MatchRoot("applications").AtName("application_groups"),
		),
	}
}

func (r *Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scope, d := config.Scope.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	shared.ValidateScope(ctx, scope, &resp.Diagnostics)

	applications, d := config.Applications.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateTenantConditions(applications, &resp.Diagnostics)
	validateApplicationSegments(applications, &resp.Diagnostics)

	loginControls, d := config.LoginControls.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateLoginControls(loginControls, &resp.Diagnostics)
	validateFormLogin(loginControls, &resp.Diagnostics)
	validateIdpLogin(loginControls, &resp.Diagnostics)
	validateSocialLogin(loginControls, &resp.Diagnostics)
	validatePasskeyLogin(loginControls, &resp.Diagnostics)

	dataControls, d := config.DataControls.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateDataControls(dataControls, &resp.Diagnostics)
	validateClipboard(dataControls, &resp.Diagnostics)
	validateMaliciousFileProtection(dataControls, &resp.Diagnostics)
	validateScreenshot(dataControls, &resp.Diagnostics)
	validateWatermarking(dataControls, &resp.Diagnostics)
	validateDataMasking(dataControls, &resp.Diagnostics)
	validateSimpleControls(dataControls, &resp.Diagnostics)

	access, d := config.Access.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateAccess(access, &resp.Diagnostics)

	tracking, d := config.Tracking.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateTracking(tracking, dataControls, access, &resp.Diagnostics)

	validatePrelogin(config.AuthenticationState, config.Mode, scope, applications, access,
		loginControls, dataControls, tracking, &resp.Diagnostics)
}

// --- empty blocks -----------------------------------------------------------

func validateLoginControls(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControls.IsNull() || loginControls.IsUnknown() {
		return
	}
	attrs := loginControls.Attributes()

	// An unknown control may yet be configured, so only null counts as missing.
	if attrs["form_login"].IsNull() &&
		attrs["idp_login"].IsNull() &&
		attrs["passkey_login"].IsNull() &&
		attrs["social_login"].IsNull() {
		diags.AddAttributeError(path.Root("login_controls"), "Empty login controls",
			"login_controls is set but configures no control. Remove the block, or "+
				"configure at least one of form_login, idp_login, passkey_login or social_login.")
	}
}

func validateDataControls(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControls.IsNull() || dataControls.IsUnknown() {
		return
	}
	attrs := dataControls.Attributes()

	// dlp_profile_id names a profile rather than being a control, so it does not count.
	if attrs["camera"].IsNull() &&
		attrs["clipboard"].IsNull() &&
		attrs["developer_tools_on_web_pages"].IsNull() &&
		attrs["file_protection"].IsNull() &&
		attrs["gen_aiprompt"].IsNull() &&
		attrs["live_page_scanning"].IsNull() &&
		attrs["malicious_file_protection"].IsNull() &&
		attrs["microphone"].IsNull() &&
		attrs["print"].IsNull() &&
		attrs["read_only_webpage"].IsNull() &&
		attrs["screenshot"].IsNull() &&
		attrs["typing_guard"].IsNull() &&
		attrs["web_user_interaction"].IsNull() &&
		attrs["webpage_data_masking"].IsNull() &&
		attrs["webpage_watermarking"].IsNull() {
		diags.AddAttributeError(path.Root("data_controls"), "Empty data controls",
			"data_controls is set but configures no control. Remove the block, or configure "+
				"at least one control.\n\ndlp_profile_id on its own is not enough: it selects a "+
				"data profile for the controls to use, so it has to accompany one.")
	}

	fileProtection, _ := attrs["file_protection"].(basetypes.ObjectValue)
	if fileProtection.IsNull() || fileProtection.IsUnknown() {
		return
	}
	fileProtectionAttrs := fileProtection.Attributes()
	if fileProtectionAttrs["file_download"].IsNull() && fileProtectionAttrs["file_upload"].IsNull() {
		diags.AddAttributeError(path.Root("data_controls").AtName("file_protection"), "Empty file protection",
			"data_controls.file_protection is set but configures neither direction. Remove the "+
				"block, or configure file_download, file_upload, or both.")
	}

	validateFileDownloadTypeFilter(fileProtection, diags)
	validateFileUploadTypeFilter(fileProtection, diags)
	validateFileDownload(fileProtection, diags)
	validateFileUpload(fileProtection, diags)
}

func validateFileDownloadTypeFilter(fileProtection basetypes.ObjectValue, diags *diag.Diagnostics) {
	if fileProtection.IsNull() || fileProtection.IsUnknown() {
		return
	}
	fileDownload, _ := fileProtection.Attributes()["file_download"].(basetypes.ObjectValue)
	if fileDownload.IsNull() || fileDownload.IsUnknown() {
		return
	}
	filter, _ := fileDownload.Attributes()["file_type_filter"].(basetypes.ObjectValue)
	if filter.IsNull() || filter.IsUnknown() {
		return
	}
	filterAttrs := filter.Attributes()

	if filterAttrs["predefined_types"].IsNull() && filterAttrs["custom_extensions"].IsNull() {
		diags.AddAttributeError(
			path.Root("data_controls").AtName("file_protection").AtName("file_download").AtName("file_type_filter"),
			"Empty file type filter",
			"data_controls.file_protection.file_download.file_type_filter names no file types. "+
				"Configure predefined_types, custom_extensions, or both.")
	}
}

func validateFileUploadTypeFilter(fileProtection basetypes.ObjectValue, diags *diag.Diagnostics) {
	if fileProtection.IsNull() || fileProtection.IsUnknown() {
		return
	}
	fileUpload, _ := fileProtection.Attributes()["file_upload"].(basetypes.ObjectValue)
	if fileUpload.IsNull() || fileUpload.IsUnknown() {
		return
	}
	filter, _ := fileUpload.Attributes()["file_type_filter"].(basetypes.ObjectValue)
	if filter.IsNull() || filter.IsUnknown() {
		return
	}
	filterAttrs := filter.Attributes()

	if filterAttrs["predefined_types"].IsNull() && filterAttrs["custom_extensions"].IsNull() {
		diags.AddAttributeError(
			path.Root("data_controls").AtName("file_protection").AtName("file_upload").AtName("file_type_filter"),
			"Empty file type filter",
			"data_controls.file_protection.file_upload.file_type_filter names no file types. "+
				"Configure predefined_types, custom_extensions, or both.")
	}
}

func validateTenantConditions(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applications.IsNull() || applications.IsUnknown() {
		return
	}
	tenantConditions, _ := applications.Attributes()["tenant_conditions"].(basetypes.ObjectValue)
	if tenantConditions.IsNull() || tenantConditions.IsUnknown() {
		return
	}
	attrs := tenantConditions.Attributes()

	if attrs["aws"].IsNull() &&
		attrs["claudeai"].IsNull() &&
		attrs["github"].IsNull() &&
		attrs["google"].IsNull() &&
		attrs["google_cloud_console"].IsNull() &&
		attrs["microsoft365"].IsNull() &&
		attrs["openai"].IsNull() &&
		attrs["slack"].IsNull() {
		diags.AddAttributeError(path.Root("applications").AtName("tenant_conditions"), "Empty tenant conditions",
			"applications.tenant_conditions is set but names no provider. Remove the block, or "+
				"configure at least one of aws, claudeai, github, google, google_cloud_console, "+
				"microsoft365, openai or slack.")
	}
}

// --- applications -------------------------------------------------------------

// Not RequiredTogether: access_mode is always set, which would demand specific on every segment.
func validateApplicationSegments(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	validateSaasSegment(applications, diags)
	validatePrivateSegment(applications, diags)
	validateNonWebSegment(applications, diags)
	validateLocalDesktopSegment(applications, diags)
	validateApplicationGroupsSegment(applications, diags)
}

func validateSaasSegment(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applications.IsNull() || applications.IsUnknown() {
		return
	}
	saas, _ := applications.Attributes()["saas"].(basetypes.ObjectValue)
	if saas.IsNull() || saas.IsUnknown() {
		return
	}
	attrs := saas.Attributes()
	at := path.Root("applications").AtName("saas")
	accessMode, _ := attrs["access_mode"].(basetypes.StringValue)
	specific, _ := attrs["specific"].(basetypes.ObjectValue)
	if accessMode.IsNull() || accessMode.IsUnknown() {
		return
	}

	if accessMode.ValueString() == "specific" && specific.IsNull() {
		diags.AddAttributeError(at, "Missing application selection",
			"applications.saas sets access_mode = \"specific\" but names no applications. "+
				"Add a specific block, or choose another access_mode.")
	}
	if accessMode.ValueString() != "specific" && !specific.IsNull() && !specific.IsUnknown() {
		diags.AddAttributeError(at, "Unused application selection",
			"applications.saas names specific applications but sets access_mode = "+
				strconv.Quote(accessMode.ValueString())+", which ignores them.\n\nSet access_mode = \"specific\" to "+
				"apply to the named applications, or remove the specific block.")
	}
}

func validatePrivateSegment(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applications.IsNull() || applications.IsUnknown() {
		return
	}
	private, _ := applications.Attributes()["private"].(basetypes.ObjectValue)
	if private.IsNull() || private.IsUnknown() {
		return
	}
	attrs := private.Attributes()
	at := path.Root("applications").AtName("private")
	accessMode, _ := attrs["access_mode"].(basetypes.StringValue)
	specific, _ := attrs["specific"].(basetypes.ObjectValue)
	if accessMode.IsNull() || accessMode.IsUnknown() {
		return
	}

	if accessMode.ValueString() == "specific" && specific.IsNull() {
		diags.AddAttributeError(at, "Missing application selection",
			"applications.private sets access_mode = \"specific\" but names no applications. "+
				"Add a specific block, or choose another access_mode.")
	}
	if accessMode.ValueString() != "specific" && !specific.IsNull() && !specific.IsUnknown() {
		diags.AddAttributeError(at, "Unused application selection",
			"applications.private names specific applications but sets access_mode = "+
				strconv.Quote(accessMode.ValueString())+", which ignores them.\n\nSet access_mode = \"specific\" to "+
				"apply to the named applications, or remove the specific block.")
	}
}

func validateNonWebSegment(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applications.IsNull() || applications.IsUnknown() {
		return
	}
	nonWeb, _ := applications.Attributes()["non_web"].(basetypes.ObjectValue)
	if nonWeb.IsNull() || nonWeb.IsUnknown() {
		return
	}
	attrs := nonWeb.Attributes()
	at := path.Root("applications").AtName("non_web")
	accessMode, _ := attrs["access_mode"].(basetypes.StringValue)
	specific, _ := attrs["specific"].(basetypes.ObjectValue)
	allowManualConnection, _ := attrs["allow_manual_connection"].(basetypes.BoolValue)
	if accessMode.IsNull() || accessMode.IsUnknown() {
		return
	}

	if accessMode.ValueString() == "specific" && specific.IsNull() {
		diags.AddAttributeError(at, "Missing application selection",
			"applications.non_web sets access_mode = \"specific\" but names no applications. "+
				"Add a specific block, or choose another access_mode.")
	}
	if accessMode.ValueString() != "specific" && !specific.IsNull() && !specific.IsUnknown() {
		diags.AddAttributeError(at, "Unused application selection",
			"applications.non_web names specific applications but sets access_mode = "+
				strconv.Quote(accessMode.ValueString())+", which ignores them.\n\nSet access_mode = \"specific\" to "+
				"apply to the named applications, or remove the specific block.")
	}
	if accessMode.ValueString() == "none" && allowManualConnection.ValueBool() {
		diags.AddAttributeError(at.AtName("allow_manual_connection"),
			"Manual connection without non-web access",
			"applications.non_web sets allow_manual_connection = true while access_mode = \"none\", "+
				"so no non-web application is in scope to connect to.")
	}
}

func validateLocalDesktopSegment(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applications.IsNull() || applications.IsUnknown() {
		return
	}
	localDesktop, _ := applications.Attributes()["local_desktop"].(basetypes.ObjectValue)
	if localDesktop.IsNull() || localDesktop.IsUnknown() {
		return
	}
	attrs := localDesktop.Attributes()
	at := path.Root("applications").AtName("local_desktop")
	accessMode, _ := attrs["access_mode"].(basetypes.StringValue)
	specific, _ := attrs["specific"].(basetypes.ObjectValue)
	if accessMode.IsNull() || accessMode.IsUnknown() {
		return
	}

	if accessMode.ValueString() == "specific" && specific.IsNull() {
		diags.AddAttributeError(at, "Missing application selection",
			"applications.local_desktop sets access_mode = \"specific\" but names no applications. "+
				"Add a specific block, or choose another access_mode.")
	}
	if accessMode.ValueString() != "specific" && !specific.IsNull() && !specific.IsUnknown() {
		diags.AddAttributeError(at, "Unused application selection",
			"applications.local_desktop names specific applications but sets access_mode = "+
				strconv.Quote(accessMode.ValueString())+", which ignores them.\n\nSet access_mode = \"specific\" to "+
				"apply to the named applications, or remove the specific block.")
	}
}

func validateApplicationGroupsSegment(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applications.IsNull() || applications.IsUnknown() {
		return
	}
	applicationGroups, _ := applications.Attributes()["application_groups"].(basetypes.ObjectValue)
	if applicationGroups.IsNull() || applicationGroups.IsUnknown() {
		return
	}
	attrs := applicationGroups.Attributes()
	at := path.Root("applications").AtName("application_groups")
	accessMode, _ := attrs["access_mode"].(basetypes.StringValue)
	specific, _ := attrs["specific"].(basetypes.ObjectValue)
	if accessMode.IsNull() || accessMode.IsUnknown() {
		return
	}

	if accessMode.ValueString() == "specific" && specific.IsNull() {
		diags.AddAttributeError(at, "Missing application selection",
			"applications.application_groups sets access_mode = \"specific\" but names no applications. "+
				"Add a specific block, or choose another access_mode.")
	}
	if accessMode.ValueString() != "specific" && !specific.IsNull() && !specific.IsUnknown() {
		diags.AddAttributeError(at, "Unused application selection",
			"applications.application_groups names specific applications but sets access_mode = "+
				strconv.Quote(accessMode.ValueString())+", which ignores them.\n\nSet access_mode = \"specific\" to "+
				"apply to the named applications, or remove the specific block.")
	}
}

// --- access -------------------------------------------------------------------

func validateAccess(access basetypes.ObjectValue, diags *diag.Diagnostics) {
	if access.IsNull() || access.IsUnknown() {
		return
	}
	attrs := access.Attributes()
	at := path.Root("access")
	action, _ := attrs["action"].(basetypes.StringValue)
	userPrompt, _ := attrs["user_prompt"].(basetypes.ObjectValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)
	enforceRedirect, _ := attrs["enforce_redirect"].(basetypes.ObjectValue)
	enforceRedirectDialogText, _ := attrs["enforce_redirect_dialog_text"].(basetypes.ObjectValue)
	authenticationDurationMinutes, _ := attrs["authentication_duration_minutes"].(basetypes.StringValue)
	mfaRequired, _ := attrs["mfa_required"].(basetypes.BoolValue)
	openInPrismaBrowser, _ := attrs["open_in_prisma_browser"].(basetypes.ObjectValue)
	addressBarLabel, _ := attrs["address_bar_label"].(basetypes.StringValue)
	customLabel, _ := attrs["custom_label"].(basetypes.ObjectValue)

	actionKnown := !action.IsNull() && !action.IsUnknown()

	if actionKnown && action.ValueString() != "prompt" && !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		diags.AddAttributeError(at.AtName("user_prompt"), "Unused access setting",
			"access.user_prompt applies only when action = \"prompt\", but action is "+
				strconv.Quote(action.ValueString())+".")
	}
	if actionKnown && action.ValueString() != "block" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused access setting",
			"access.custom_dialog_text applies only when action = \"block\", but action is "+
				strconv.Quote(action.ValueString())+".")
	}
	if actionKnown && action.ValueString() != "redirect" && !enforceRedirect.IsNull() && !enforceRedirect.IsUnknown() {
		diags.AddAttributeError(at.AtName("enforce_redirect"), "Unused access setting",
			"access.enforce_redirect applies only when action = \"redirect\", but action is "+
				strconv.Quote(action.ValueString())+".")
	}
	if actionKnown && action.ValueString() != "redirect" && !enforceRedirectDialogText.IsNull() && !enforceRedirectDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("enforce_redirect_dialog_text"), "Unused access setting",
			"access.enforce_redirect_dialog_text applies only when action = \"redirect\", but action is "+
				strconv.Quote(action.ValueString())+".")
	}

	if action.ValueString() == "redirect" && enforceRedirect.IsNull() {
		diags.AddAttributeError(at.AtName("enforce_redirect"), "Missing redirect target",
			"access sets action = \"redirect\" but configures no enforce_redirect, so there is "+
				"nowhere to redirect to.")
	}

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
		promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
		if promptMode.ValueString() == "none" && !promptDuration.IsNull() && !promptDuration.IsUnknown() {
			diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
				"Unused prompt duration",
				"access.user_prompt sets duration_minutes while mode = \"none\", which shows no "+
					"prompt, so there is no window to keep.")
		}
	}

	mfaRequiredIsFalse := mfaRequired.IsNull() || (!mfaRequired.IsUnknown() && !mfaRequired.ValueBool())
	if !authenticationDurationMinutes.IsNull() && !authenticationDurationMinutes.IsUnknown() && mfaRequiredIsFalse {
		diags.AddAttributeError(at.AtName("authentication_duration_minutes"),
			"Authentication window without MFA",
			"access.authentication_duration_minutes sets how long an MFA challenge lasts, so it "+
				"applies only when mfa_required = true.")
	}

	if !openInPrismaBrowser.IsNull() && !openInPrismaBrowser.IsUnknown() {
		autoRedirect, _ := openInPrismaBrowser.Attributes()["auto_redirect_to_prisma_browser"].(basetypes.BoolValue)
		redirect, _ := openInPrismaBrowser.Attributes()["redirect_to_prisma_browser"].(basetypes.BoolValue)
		redirectIsFalse := redirect.IsNull() || (!redirect.IsUnknown() && !redirect.ValueBool())
		if autoRedirect.ValueBool() && redirectIsFalse {
			diags.AddAttributeError(at.AtName("open_in_prisma_browser").AtName("auto_redirect_to_prisma_browser"),
				"Automatic redirect without redirect",
				"access.open_in_prisma_browser sets auto_redirect_to_prisma_browser = true while "+
					"redirect_to_prisma_browser = false. The first automates the second; it cannot "+
					"happen on its own.")
		}
	}

	// Both directions turn on the literal "custom", so an unknown label settles nothing.
	if addressBarLabel.IsNull() || addressBarLabel.IsUnknown() {
		return
	}
	if addressBarLabel.ValueString() == "custom" && customLabel.IsNull() {
		diags.AddAttributeError(at.AtName("custom_label"), "Missing custom label",
			"access sets address_bar_label = \"custom\" but configures no custom_label, so the "+
				"address bar has nothing to show.")
	}
	if addressBarLabel.ValueString() != "custom" && !customLabel.IsNull() && !customLabel.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_label"), "Unused custom label",
			"access.custom_label is shown only when address_bar_label = \"custom\", but "+
				"address_bar_label is "+strconv.Quote(addressBarLabel.ValueString())+".")
	}
}

// --- tracking -----------------------------------------------------------------

// The anonymized log level counts as neither "on" nor "enhanced".
func validateTracking(tracking, dataControls, access basetypes.ObjectValue, diags *diag.Diagnostics) {
	if tracking.IsNull() || tracking.IsUnknown() {
		return
	}
	attrs := tracking.Attributes()
	at := path.Root("tracking")
	logLevel, _ := attrs["log_level"].(basetypes.StringValue)
	sessionRecording, _ := attrs["session_recording"].(basetypes.BoolValue)
	shouldLogQueryParams, _ := attrs["should_log_query_params"].(basetypes.BoolValue)
	evidenceType, _ := attrs["evidence_type"].(basetypes.StringValue)
	shouldLogGenAiPrompt, _ := attrs["should_log_gen_ai_prompt"].(basetypes.BoolValue)
	dataSnippet, _ := attrs["data_snippet"].(basetypes.BoolValue)
	evidenceStorage, _ := attrs["evidence_storage"].(basetypes.BoolValue)

	levelKnown := !logLevel.IsNull() && !logLevel.IsUnknown()
	level := logLevel.ValueString()

	if level == "off" && sessionRecording.ValueBool() {
		diags.AddAttributeError(at.AtName("log_level"), "Session recording without logging",
			"tracking sets session_recording = true while log_level = \"off\". Recording a session "+
				"is a form of logging, so the rule would record nothing.")
	}

	if levelKnown && level != "on" && shouldLogQueryParams.ValueBool() {
		diags.AddAttributeError(at.AtName("should_log_query_params"), "Unused tracking setting",
			"tracking.should_log_query_params applies only when log_level is \"on\", but log_level is "+
				strconv.Quote(level)+".")
	}
	if levelKnown && level != "enhanced" && !evidenceType.IsNull() && !evidenceType.IsUnknown() {
		diags.AddAttributeError(at.AtName("evidence_type"), "Unused tracking setting",
			"tracking.evidence_type applies only when log_level is \"enhanced\", but log_level is "+
				strconv.Quote(level)+".")
	}
	if levelKnown && level != "on" && level != "enhanced" && shouldLogGenAiPrompt.ValueBool() {
		diags.AddAttributeError(at.AtName("should_log_gen_ai_prompt"), "Unused tracking setting",
			"tracking.should_log_gen_ai_prompt applies only when log_level is \"on\" or \"enhanced\", "+
				"but log_level is "+strconv.Quote(level)+".")
	}
	if levelKnown && level != "on" && level != "enhanced" && dataSnippet.ValueBool() {
		diags.AddAttributeError(at.AtName("data_snippet"), "Unused tracking setting",
			"tracking.data_snippet applies only when log_level is \"on\" or \"enhanced\", "+
				"but log_level is "+strconv.Quote(level)+".")
	}
	if levelKnown && level != "on" && level != "enhanced" && evidenceStorage.ValueBool() {
		diags.AddAttributeError(at.AtName("evidence_storage"), "Unused tracking setting",
			"tracking.evidence_storage applies only when log_level is \"on\" or \"enhanced\", "+
				"but log_level is "+strconv.Quote(level)+".")
	}

	// Unknown data controls may yet hold the control, so only a definite absence counts.
	genAiPromptMissing := dataControls.IsNull() ||
		(!dataControls.IsUnknown() && dataControls.Attributes()["gen_aiprompt"].IsNull())
	if shouldLogGenAiPrompt.ValueBool() && genAiPromptMissing {
		diags.AddAttributeError(at.AtName("should_log_gen_ai_prompt"), "Missing GenAI prompt control",
			"tracking.should_log_gen_ai_prompt logs the prompts the gen_aiprompt data control "+
				"inspects, so it needs data_controls.gen_aiprompt to be configured.")
	}

	// Captured content only exists when something scans for it and the request was not blocked.
	if !dataSnippet.ValueBool() && !evidenceStorage.ValueBool() {
		return
	}
	if !access.IsNull() && !access.IsUnknown() {
		accessAction, _ := access.Attributes()["action"].(basetypes.StringValue)
		if accessAction.ValueString() == "block" {
			diags.AddAttributeError(at, "Content scanning on a block rule",
				"tracking.data_snippet and tracking.evidence_storage record the content a rule "+
					"matched, but access.action = \"block\" stops the request before there is any.")
		}
	}
	dlpProfileMissing := dataControls.IsNull() ||
		(!dataControls.IsUnknown() && dataControls.Attributes()["dlp_profile_id"].IsNull())
	if dlpProfileMissing {
		diags.AddAttributeError(at, "Content scanning without a data profile",
			"tracking.data_snippet and tracking.evidence_storage record the content a rule "+
				"matched, so they need data_controls.dlp_profile_id to say what to look for.")
	}
}

// --- pre-login ----------------------------------------------------------------

// A pre-login rule applies to anonymous users: no identity to scope by, no session to log.
func validatePrelogin(
	authenticationState basetypes.StringValue,
	mode basetypes.StringValue,
	scope basetypes.ObjectValue,
	applications basetypes.ObjectValue,
	access basetypes.ObjectValue,
	loginControls basetypes.ObjectValue,
	dataControls basetypes.ObjectValue,
	tracking basetypes.ObjectValue,
	diags *diag.Diagnostics,
) {
	if authenticationState.ValueString() != "unauthenticated" {
		return
	}

	// Only the id sets count, so an all-"any" scope read back from GET is not a scope.
	scopeHasConditions := false
	if !scope.IsNull() && !scope.IsUnknown() {
		scopeAttrs := scope.Attributes()

		users, _ := scopeAttrs["users"].(basetypes.ObjectValue)
		if !users.IsNull() && !users.IsUnknown() {
			userIds, _ := users.Attributes()["users"].(basetypes.SetValue)
			userGroupIds, _ := users.Attributes()["user_groups"].(basetypes.SetValue)
			if !userIds.IsNull() && (userIds.IsUnknown() || len(userIds.Elements()) > 0) {
				scopeHasConditions = true
			}
			if !userGroupIds.IsNull() && (userGroupIds.IsUnknown() || len(userGroupIds.Elements()) > 0) {
				scopeHasConditions = true
			}
		}

		deviceGroups, _ := scopeAttrs["device_groups"].(basetypes.ObjectValue)
		if !deviceGroups.IsNull() && !deviceGroups.IsUnknown() {
			deviceGroupIds, _ := deviceGroups.Attributes()["device_groups"].(basetypes.SetValue)
			if !deviceGroupIds.IsNull() && (deviceGroupIds.IsUnknown() || len(deviceGroupIds.Elements()) > 0) {
				scopeHasConditions = true
			}
		}

		locations, _ := scopeAttrs["locations"].(basetypes.ObjectValue)
		if !locations.IsNull() && !locations.IsUnknown() {
			locationIds, _ := locations.Attributes()["locations"].(basetypes.SetValue)
			if !locationIds.IsNull() && (locationIds.IsUnknown() || len(locationIds.Elements()) > 0) {
				scopeHasConditions = true
			}
		}

		privateIps, _ := scopeAttrs["private_ips"].(basetypes.ObjectValue)
		if !privateIps.IsNull() && !privateIps.IsUnknown() {
			privateIpList, _ := privateIps.Attributes()["private_ips"].(basetypes.SetValue)
			if !privateIpList.IsNull() && (privateIpList.IsUnknown() || len(privateIpList.Elements()) > 0) {
				scopeHasConditions = true
			}
		}

		publicIps, _ := scopeAttrs["public_ips"].(basetypes.ObjectValue)
		if !publicIps.IsNull() && !publicIps.IsUnknown() {
			publicIpList, _ := publicIps.Attributes()["public_ips"].(basetypes.SetValue)
			if !publicIpList.IsNull() && (publicIpList.IsUnknown() || len(publicIpList.Elements()) > 0) {
				scopeHasConditions = true
			}
		}
	}
	if scopeHasConditions {
		diags.AddAttributeError(path.Root("scope"), "Scope on a pre-login rule",
			"scope cannot be set when authentication_state = \"unauthenticated\". A pre-login rule "+
				"applies to anonymous users, who match no scope condition.")
	}

	if mode.ValueString() == "monitor" {
		diags.AddAttributeError(path.Root("mode"), "Monitor mode on a pre-login rule",
			"mode = \"monitor\" is not allowed when authentication_state = \"unauthenticated\". "+
				"Use \"active\" or \"disabled\".")
	}

	validatePreloginApplications(applications, diags)
	validatePreloginAccess(access, diags)

	if !loginControls.IsNull() {
		diags.AddAttributeError(path.Root("login_controls"), "Login controls on a pre-login rule",
			"login_controls govern how a user signs in, so they cannot apply when "+
				"authentication_state = \"unauthenticated\".")
	}
	if !dataControls.IsNull() {
		diags.AddAttributeError(path.Root("data_controls"), "Data controls on a pre-login rule",
			"data_controls are not allowed when authentication_state = \"unauthenticated\".")
	}

	validatePreloginTracking(tracking, diags)
}

func validatePreloginApplications(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applications.IsNull() || applications.IsUnknown() {
		return
	}
	attrs := applications.Attributes()
	at := path.Root("applications")
	saas, _ := attrs["saas"].(basetypes.ObjectValue)
	private, _ := attrs["private"].(basetypes.ObjectValue)
	nonWeb, _ := attrs["non_web"].(basetypes.ObjectValue)
	localDesktop, _ := attrs["local_desktop"].(basetypes.ObjectValue)
	applicationGroups, _ := attrs["application_groups"].(basetypes.ObjectValue)
	tenantConditions, _ := attrs["tenant_conditions"].(basetypes.ObjectValue)

	if !private.IsNull() && !private.IsUnknown() {
		privateMode, _ := private.Attributes()["access_mode"].(basetypes.StringValue)
		if !privateMode.IsNull() && !privateMode.IsUnknown() && privateMode.ValueString() != "none" {
			diags.AddAttributeError(at.AtName("private"), "Non-SaaS application on a pre-login rule",
				"only saas and application_groups can be configured when authentication_state = "+
					"\"unauthenticated\". Set applications.private.access_mode = \"none\".")
		}
	}

	if !nonWeb.IsNull() && !nonWeb.IsUnknown() {
		nonWebMode, _ := nonWeb.Attributes()["access_mode"].(basetypes.StringValue)
		allowManualConnection, _ := nonWeb.Attributes()["allow_manual_connection"].(basetypes.BoolValue)
		nonWebModeActive := !nonWebMode.IsNull() && !nonWebMode.IsUnknown() && nonWebMode.ValueString() != "none"
		if nonWebModeActive || allowManualConnection.ValueBool() {
			diags.AddAttributeError(at.AtName("non_web"), "Non-SaaS application on a pre-login rule",
				"only saas and application_groups can be configured when authentication_state = "+
					"\"unauthenticated\". Set applications.non_web.access_mode = \"none\".")
		}
	}

	if !localDesktop.IsNull() && !localDesktop.IsUnknown() {
		localDesktopMode, _ := localDesktop.Attributes()["access_mode"].(basetypes.StringValue)
		if !localDesktopMode.IsNull() && !localDesktopMode.IsUnknown() && localDesktopMode.ValueString() != "none" {
			diags.AddAttributeError(at.AtName("local_desktop"), "Non-SaaS application on a pre-login rule",
				"only saas and application_groups can be configured when authentication_state = "+
					"\"unauthenticated\". Set applications.local_desktop.access_mode = \"none\".")
		}
	}

	if !tenantConditions.IsNull() && !tenantConditions.IsUnknown() {
		diags.AddAttributeError(at.AtName("tenant_conditions"), "Tenant conditions on a pre-login rule",
			"tenant_conditions match a signed-in account's tenant, which an anonymous user "+
				"does not have.")
	}

	if !saas.IsNull() && !saas.IsUnknown() {
		saasSpecific, _ := saas.Attributes()["specific"].(basetypes.ObjectValue)
		if !saasSpecific.IsNull() && !saasSpecific.IsUnknown() {
			webClassifications := saasSpecific.Attributes()["web_classifications"]
			if !webClassifications.IsNull() && !webClassifications.IsUnknown() {
				diags.AddAttributeError(at.AtName("saas").AtName("specific").AtName("web_classifications"),
					"Web classifications on a pre-login rule",
					"web_classifications are not allowed when authentication_state = \"unauthenticated\".")
			}
		}
	}

	// A pre-login rule still has to say what it applies to.
	saasActive := false
	if !saas.IsNull() && !saas.IsUnknown() {
		saasMode, _ := saas.Attributes()["access_mode"].(basetypes.StringValue)
		if saasMode.IsNull() || saasMode.IsUnknown() || saasMode.ValueString() != "none" {
			saasActive = true
		}
	}
	groupsActive := false
	if !applicationGroups.IsNull() && !applicationGroups.IsUnknown() {
		groupsMode, _ := applicationGroups.Attributes()["access_mode"].(basetypes.StringValue)
		if groupsMode.IsNull() || groupsMode.IsUnknown() || groupsMode.ValueString() == "specific" {
			groupsActive = true
		}
	}
	if !saasActive && !groupsActive {
		diags.AddAttributeError(at, "Pre-login rule applies to nothing",
			"a pre-login rule must name at least one saas application, set saas.access_mode = "+
				"\"any\", or configure application_groups.")
	}
}

// A pre-login rule may set action and nothing else.
func validatePreloginAccess(access basetypes.ObjectValue, diags *diag.Diagnostics) {
	if access.IsNull() || access.IsUnknown() {
		return
	}
	attrs := access.Attributes()
	at := path.Root("access")
	action, _ := attrs["action"].(basetypes.StringValue)
	addressBarLabel := attrs["address_bar_label"]
	authenticationDurationMinutes := attrs["authentication_duration_minutes"]
	customDialogText := attrs["custom_dialog_text"]
	customLabel := attrs["custom_label"]
	enforceRedirect := attrs["enforce_redirect"]
	enforceRedirectDialogText := attrs["enforce_redirect_dialog_text"]
	mfaRequired, _ := attrs["mfa_required"].(basetypes.BoolValue)
	openInPrismaBrowser := attrs["open_in_prisma_browser"]
	userPrompt := attrs["user_prompt"]
	webpageFrame := attrs["webpage_frame"]

	if !action.IsNull() && !action.IsUnknown() && action.ValueString() != "allow" && action.ValueString() != "block" {
		diags.AddAttributeError(at.AtName("action"), "Unsupported action on a pre-login rule",
			"access.action must be \"allow\" or \"block\" when authentication_state = "+
				"\"unauthenticated\"; "+strconv.Quote(action.ValueString())+" is not allowed.")
	}

	if !addressBarLabel.IsNull() && !addressBarLabel.IsUnknown() {
		diags.AddAttributeError(at.AtName("address_bar_label"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.address_bar_label.")
	}
	if !authenticationDurationMinutes.IsNull() && !authenticationDurationMinutes.IsUnknown() {
		diags.AddAttributeError(at.AtName("authentication_duration_minutes"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.authentication_duration_minutes.")
	}
	if !customDialogText.IsNull() && !customDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.custom_dialog_text.")
	}
	if !customLabel.IsNull() && !customLabel.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_label"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.custom_label.")
	}
	if !enforceRedirect.IsNull() && !enforceRedirect.IsUnknown() {
		diags.AddAttributeError(at.AtName("enforce_redirect"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.enforce_redirect.")
	}
	if !enforceRedirectDialogText.IsNull() && !enforceRedirectDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("enforce_redirect_dialog_text"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.enforce_redirect_dialog_text.")
	}
	// false is the schema default, so only true is a violation.
	if mfaRequired.ValueBool() {
		diags.AddAttributeError(at.AtName("mfa_required"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.mfa_required.")
	}
	if !openInPrismaBrowser.IsNull() && !openInPrismaBrowser.IsUnknown() {
		diags.AddAttributeError(at.AtName("open_in_prisma_browser"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.open_in_prisma_browser.")
	}
	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		diags.AddAttributeError(at.AtName("user_prompt"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.user_prompt.")
	}
	if !webpageFrame.IsNull() && !webpageFrame.IsUnknown() {
		diags.AddAttributeError(at.AtName("webpage_frame"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.webpage_frame.")
	}
}

// GET reports log_level "off" and false booleans for a pre-login rule, so those have to round-trip.
func validatePreloginTracking(tracking basetypes.ObjectValue, diags *diag.Diagnostics) {
	if tracking.IsNull() || tracking.IsUnknown() {
		return
	}
	attrs := tracking.Attributes()
	at := path.Root("tracking")
	logLevel, _ := attrs["log_level"].(basetypes.StringValue)
	sessionRecording, _ := attrs["session_recording"].(basetypes.BoolValue)
	dataSnippet, _ := attrs["data_snippet"].(basetypes.BoolValue)
	evidenceStorage, _ := attrs["evidence_storage"].(basetypes.BoolValue)
	evidenceType, _ := attrs["evidence_type"].(basetypes.StringValue)
	shouldLogGenAiPrompt, _ := attrs["should_log_gen_ai_prompt"].(basetypes.BoolValue)
	shouldLogQueryParams, _ := attrs["should_log_query_params"].(basetypes.BoolValue)

	if !logLevel.IsNull() && !logLevel.IsUnknown() && logLevel.ValueString() != "off" {
		diags.AddAttributeError(at.AtName("log_level"), "Logging on a pre-login rule",
			"tracking.log_level must be \"off\" when authentication_state = \"unauthenticated\": "+
				"there is no signed-in user to attribute activity to.")
	}
	if sessionRecording.ValueBool() {
		diags.AddAttributeError(at.AtName("session_recording"), "Session recording on a pre-login rule",
			"tracking.session_recording must be false when authentication_state = \"unauthenticated\".")
	}
	if dataSnippet.ValueBool() {
		diags.AddAttributeError(at.AtName("data_snippet"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.data_snippet.")
	}
	if evidenceStorage.ValueBool() {
		diags.AddAttributeError(at.AtName("evidence_storage"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.evidence_storage.")
	}
	if !evidenceType.IsNull() && !evidenceType.IsUnknown() {
		diags.AddAttributeError(at.AtName("evidence_type"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.evidence_type.")
	}
	if shouldLogGenAiPrompt.ValueBool() {
		diags.AddAttributeError(at.AtName("should_log_gen_ai_prompt"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.should_log_gen_ai_prompt.")
	}
	if shouldLogQueryParams.ValueBool() {
		diags.AddAttributeError(at.AtName("should_log_query_params"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.should_log_query_params.")
	}
}

// --- login controls -------------------------------------------------------------

// A login prompt cannot hold a "0" window, unlike a data control prompt.
func validateFormLogin(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControls.IsNull() || loginControls.IsUnknown() {
		return
	}
	control, _ := loginControls.Attributes()["form_login"].(basetypes.ObjectValue)
	if control.IsNull() || control.IsUnknown() {
		return
	}
	at := path.Root("login_controls").AtName("form_login")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	domains, _ := attrs["domains"].(basetypes.ListValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)
	userPrompt, _ := attrs["user_prompt"].(basetypes.ObjectValue)
	mfaRequired, _ := attrs["mfa_required"].(basetypes.BoolValue)
	accountProtection, _ := attrs["account_protection"].(basetypes.BoolValue)
	sharedAccountProtection, _ := attrs["shared_account_protection"].(basetypes.BoolValue)

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
		promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
		if !promptDuration.IsNull() && !promptDuration.IsUnknown() {
			if promptMode.ValueString() == "none" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"login_controls.form_login.user_prompt sets duration_minutes while mode = \"none\", "+
						"which shows no prompt, so there is no window to keep.")
			}
			if promptDuration.ValueString() == "0" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unsupported prompt duration",
					"login_controls.form_login.user_prompt sets duration_minutes = \"0\", which a login "+
						"prompt cannot hold. The shortest supported window is \"10\".\n\nData controls do "+
						"accept \"0\"; login controls do not.")
			}
		}
	}

	if action.IsNull() || action.IsUnknown() {
		return
	}
	namesDomains := action.ValueString() == "allowSpecificDomains" || action.ValueString() == "blockSpecificDomains"

	if namesDomains && !domains.IsUnknown() && len(domains.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("domains"), "Missing domains",
			"login_controls.form_login sets action = "+strconv.Quote(action.ValueString())+" but names no "+
				"domains, so the rule would match nothing.")
	}
	if !namesDomains && !domains.IsUnknown() && len(domains.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("domains"), "Unused domains",
			"login_controls.form_login names domains while action = "+strconv.Quote(action.ValueString())+
				", which applies to every domain.")
	}

	if action.ValueString() == "allowAll" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused form_login setting",
			"login_controls.form_login.custom_dialog_text is shown when a login is stopped, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
	if action.ValueString() == "allowAll" && !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		diags.AddAttributeError(at.AtName("user_prompt"), "Unused form_login setting",
			"login_controls.form_login.user_prompt prompts before a login is stopped, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
	if action.ValueString() == "blockAll" && mfaRequired.ValueBool() {
		diags.AddAttributeError(at.AtName("mfa_required"), "Unused form_login setting",
			"login_controls.form_login.mfa_required challenges a login that proceeds, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
	if action.ValueString() == "blockAll" && accountProtection.ValueBool() {
		diags.AddAttributeError(at.AtName("account_protection"), "Unused form_login setting",
			"login_controls.form_login.account_protection protects a login that proceeds, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}

	if sharedAccountProtection.ValueBool() && !accountProtection.ValueBool() && !accountProtection.IsUnknown() {
		diags.AddAttributeError(at.AtName("shared_account_protection"),
			"Shared account protection without account protection",
			"login_controls.form_login.shared_account_protection extends account_protection, so it "+
				"needs account_protection = true.")
	}
}

func validateIdpLogin(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControls.IsNull() || loginControls.IsUnknown() {
		return
	}
	control, _ := loginControls.Attributes()["idp_login"].(basetypes.ObjectValue)
	if control.IsNull() || control.IsUnknown() {
		return
	}
	at := path.Root("login_controls").AtName("idp_login")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	providerList, _ := attrs["providers"].(basetypes.ListValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)
	userPrompt, _ := attrs["user_prompt"].(basetypes.ObjectValue)

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
		promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
		if !promptDuration.IsNull() && !promptDuration.IsUnknown() {
			if promptMode.ValueString() == "none" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"login_controls.idp_login.user_prompt sets duration_minutes while mode = \"none\", "+
						"which shows no prompt, so there is no window to keep.")
			}
			if promptDuration.ValueString() == "0" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unsupported prompt duration",
					"login_controls.idp_login.user_prompt sets duration_minutes = \"0\", which a login "+
						"prompt cannot hold. The shortest supported window is \"10\".\n\nData controls do "+
						"accept \"0\"; login controls do not.")
			}
		}
	}

	// Compared after trimming and lowercasing, which a schema uniqueItems would miss.
	providersKnown := !providerList.IsUnknown()
	var providers []string
	if providersKnown {
		for _, element := range providerList.Elements() {
			provider, _ := element.(basetypes.StringValue)
			if provider.IsNull() || provider.IsUnknown() {
				providersKnown = false
				providers = nil
				break
			}
			providers = append(providers, provider.ValueString())
		}
	}
	if providersKnown {
		seen := make(map[string]struct{}, len(providers))
		for _, provider := range providers {
			normalized := strings.ToLower(strings.TrimSpace(provider))
			if _, duplicate := seen[normalized]; duplicate {
				diags.AddAttributeError(at.AtName("providers"), "Duplicate provider",
					"login_controls.idp_login lists "+strconv.Quote(provider)+" twice. Providers are "+
						"compared after trimming whitespace and lowercasing.")
				break
			}
			seen[normalized] = struct{}{}
		}
	}

	if action.IsNull() || action.IsUnknown() {
		return
	}
	namesProviders := action.ValueString() == "allowSpecific" || action.ValueString() == "blockSpecific"

	if namesProviders && !providerList.IsUnknown() && len(providerList.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("providers"), "Missing providers",
			"login_controls.idp_login sets action = "+strconv.Quote(action.ValueString())+" but names no "+
				"providers, so the rule would match nothing.")
	}
	if !namesProviders && !providerList.IsUnknown() && len(providerList.Elements()) > 0 {
		diags.AddAttributeError(at.AtName("providers"), "Unused providers",
			"login_controls.idp_login names providers while action = "+strconv.Quote(action.ValueString())+
				", which applies to every provider.")
	}

	if action.ValueString() == "allowAll" && !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		diags.AddAttributeError(at.AtName("user_prompt"), "Unused idp_login setting",
			"login_controls.idp_login.user_prompt prompts before a login is stopped, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
	if action.ValueString() == "allowAll" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused idp_login setting",
			"login_controls.idp_login.custom_dialog_text is shown when a login is stopped, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
}

func validateSocialLogin(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControls.IsNull() || loginControls.IsUnknown() {
		return
	}
	control, _ := loginControls.Attributes()["social_login"].(basetypes.ObjectValue)
	if control.IsNull() || control.IsUnknown() {
		return
	}
	at := path.Root("login_controls").AtName("social_login")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	providerList, _ := attrs["providers"].(basetypes.ListValue)
	googleDomainList, _ := attrs["google_allowed_domains"].(basetypes.ListValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)
	userPrompt, _ := attrs["user_prompt"].(basetypes.ObjectValue)
	mfaRequired, _ := attrs["mfa_required"].(basetypes.BoolValue)

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
		promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
		if !promptDuration.IsNull() && !promptDuration.IsUnknown() {
			if promptMode.ValueString() == "none" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"login_controls.social_login.user_prompt sets duration_minutes while mode = \"none\", "+
						"which shows no prompt, so there is no window to keep.")
			}
			if promptDuration.ValueString() == "0" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unsupported prompt duration",
					"login_controls.social_login.user_prompt sets duration_minutes = \"0\", which a login "+
						"prompt cannot hold. The shortest supported window is \"10\".\n\nData controls do "+
						"accept \"0\"; login controls do not.")
			}
		}
	}

	providersKnown := !providerList.IsUnknown()
	var providers []string
	if providersKnown {
		for _, element := range providerList.Elements() {
			provider, _ := element.(basetypes.StringValue)
			if provider.IsNull() || provider.IsUnknown() {
				providersKnown = false
				providers = nil
				break
			}
			providers = append(providers, provider.ValueString())
		}
	}

	googleDomainsKnown := !googleDomainList.IsUnknown()
	var googleDomains []string
	if googleDomainsKnown {
		for _, element := range googleDomainList.Elements() {
			domain, _ := element.(basetypes.StringValue)
			if domain.IsNull() || domain.IsUnknown() {
				googleDomainsKnown = false
				googleDomains = nil
				break
			}
			googleDomains = append(googleDomains, domain.ValueString())
		}
	}

	// google_allowed_domains narrows the google provider, so google has to be named.
	if googleDomainsKnown && len(googleDomains) > 0 && providersKnown && !slices.Contains(providers, "google") {
		diags.AddAttributeError(at.AtName("google_allowed_domains"), "Google domains without the Google provider",
			"login_controls.social_login.google_allowed_domains narrows Google sign-in, so "+
				"\"google\" has to be one of the providers.")
	}
	for _, domain := range googleDomains {
		if !strings.HasPrefix(domain, "@") || len(domain) < 2 {
			diags.AddAttributeError(at.AtName("google_allowed_domains"), "Invalid Google domain",
				"login_controls.social_login.google_allowed_domains lists "+strconv.Quote(domain)+
					". Each entry is an @-prefixed domain, for example \"@company.com\".")
			break
		}
	}

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() == "blockSpecific" && providersKnown && len(providers) == 0 {
		diags.AddAttributeError(at.AtName("providers"), "Missing providers",
			"login_controls.social_login sets action = \"blockSpecific\" but names no providers, "+
				"so the rule would block nothing.")
	}
	if action.ValueString() == "allowAll" && providersKnown && len(providers) > 0 {
		diags.AddAttributeError(at.AtName("providers"), "Unused providers",
			"login_controls.social_login names providers while action = \"allowAll\", which "+
				"applies to every provider.")
	}

	if action.ValueString() == "allowAll" && !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		diags.AddAttributeError(at.AtName("user_prompt"), "Unused social_login setting",
			"login_controls.social_login.user_prompt prompts before a login is stopped, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
	if action.ValueString() == "allowAll" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused social_login setting",
			"login_controls.social_login.custom_dialog_text is shown when a login is stopped, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
	if action.ValueString() == "blockSpecific" && mfaRequired.ValueBool() {
		diags.AddAttributeError(at.AtName("mfa_required"), "Unused social_login setting",
			"login_controls.social_login.mfa_required challenges a login that proceeds, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
}

func validatePasskeyLogin(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControls.IsNull() || loginControls.IsUnknown() {
		return
	}
	control, _ := loginControls.Attributes()["passkey_login"].(basetypes.ObjectValue)
	if control.IsNull() || control.IsUnknown() {
		return
	}
	at := path.Root("login_controls").AtName("passkey_login")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)
	userPrompt, _ := attrs["user_prompt"].(basetypes.ObjectValue)
	mfaRequired, _ := attrs["mfa_required"].(basetypes.BoolValue)

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
		promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
		if !promptDuration.IsNull() && !promptDuration.IsUnknown() {
			if promptMode.ValueString() == "none" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"login_controls.passkey_login.user_prompt sets duration_minutes while mode = \"none\", "+
						"which shows no prompt, so there is no window to keep.")
			}
			if promptDuration.ValueString() == "0" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unsupported prompt duration",
					"login_controls.passkey_login.user_prompt sets duration_minutes = \"0\", which a login "+
						"prompt cannot hold. The shortest supported window is \"10\".\n\nData controls do "+
						"accept \"0\"; login controls do not.")
			}
		}
	}

	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() == "block" && mfaRequired.ValueBool() {
		diags.AddAttributeError(at.AtName("mfa_required"), "Unused passkey_login setting",
			"login_controls.passkey_login.mfa_required challenges a login that proceeds, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
	if action.ValueString() == "allow" && !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		diags.AddAttributeError(at.AtName("user_prompt"), "Unused passkey_login setting",
			"login_controls.passkey_login.user_prompt prompts before a login is stopped, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
	if action.ValueString() == "allow" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused passkey_login setting",
			"login_controls.passkey_login.custom_dialog_text is shown when a login is stopped, but action is "+
				strconv.Quote(action.ValueString())+", which ignores it.")
	}
}

// --- data controls --------------------------------------------------------------

// A prompt is only meaningful on the restrictive action: a blocked copy-out can be bypassed, an allowed paste-in warned about.
func validateClipboard(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControls.IsNull() || dataControls.IsUnknown() {
		return
	}
	clipboard, _ := dataControls.Attributes()["clipboard"].(basetypes.ObjectValue)
	if clipboard.IsNull() || clipboard.IsUnknown() {
		return
	}
	at := path.Root("data_controls").AtName("clipboard")
	dataOut, _ := clipboard.Attributes()["data_out"].(basetypes.ObjectValue)
	dataIn, _ := clipboard.Attributes()["data_in"].(basetypes.ObjectValue)

	anyActive := false
	allKnown := true

	if !dataOut.IsNull() && !dataOut.IsUnknown() {
		validateClipboardDataOut(dataOut, diags)
		dataOutActive, _ := dataOut.Attributes()["active"].(basetypes.BoolValue)
		if dataOutActive.IsUnknown() {
			allKnown = false
		}
		if dataOutActive.ValueBool() {
			anyActive = true
		}
	}

	if !dataIn.IsNull() && !dataIn.IsUnknown() {
		validateClipboardDataIn(dataIn, diags)
		dataInActive, _ := dataIn.Attributes()["active"].(basetypes.BoolValue)
		if dataInActive.IsUnknown() {
			allKnown = false
		}
		if dataInActive.ValueBool() {
			anyActive = true
		}
	}

	if !anyActive && allKnown {
		diags.AddAttributeError(at, "Clipboard control does nothing",
			"data_controls.clipboard sets active = false in both directions, so it governs "+
				"nothing. Set data_in.active or data_out.active to true, or remove the control.")
	}
}

func validateClipboardDataOut(dataOut basetypes.ObjectValue, diags *diag.Diagnostics) {
	at := path.Root("data_controls").AtName("clipboard").AtName("data_out")
	attrs := dataOut.Attributes()
	active, _ := attrs["active"].(basetypes.BoolValue)
	action, _ := attrs["action"].(basetypes.StringValue)
	excludeOmnibox, _ := attrs["exclude_omnibox"].(basetypes.BoolValue)
	userPrompt, _ := attrs["user_prompt"].(basetypes.ObjectValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)

	if active.IsNull() || (!active.IsUnknown() && !active.ValueBool()) {
		if !action.IsNull() && !action.IsUnknown() {
			diags.AddAttributeError(at.AtName("action"), "Unused clipboard setting",
				"data_controls.clipboard.data_out.action has no effect while active = false.")
		}
		if excludeOmnibox.ValueBool() {
			diags.AddAttributeError(at.AtName("exclude_omnibox"), "Unused clipboard setting",
				"data_controls.clipboard.data_out.exclude_omnibox has no effect while active = false.")
		}
		if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
			diags.AddAttributeError(at.AtName("user_prompt"), "Unused clipboard setting",
				"data_controls.clipboard.data_out.user_prompt has no effect while active = false.")
		}
		if !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused clipboard setting",
				"data_controls.clipboard.data_out.custom_dialog_text has no effect while active = false.")
		}
		return
	}
	if !active.ValueBool() {
		return
	}

	if action.IsNull() {
		diags.AddAttributeError(at.AtName("action"), "Missing clipboard action",
			"data_controls.clipboard.data_out is active but sets no action, so it does not say what to do.")
	}
	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() != "block" && excludeOmnibox.ValueBool() {
		diags.AddAttributeError(at.AtName("exclude_omnibox"), "Unused clipboard exclusion",
			"data_controls.clipboard.data_out.exclude_omnibox exempts the address bar from a block, so it "+
				"applies only when action = \"block\".")
	}

	if userPrompt.IsNull() || userPrompt.IsUnknown() {
		return
	}
	promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
	promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
	promptModeKnown := !promptMode.IsNull() && !promptMode.IsUnknown()

	if promptModeKnown && promptMode.ValueString() != "none" && action.ValueString() != "block" {
		diags.AddAttributeError(at.AtName("user_prompt"), "Unused clipboard prompt",
			"data_controls.clipboard.data_out.user_prompt applies only when action = \"block\", but it is "+
				strconv.Quote(action.ValueString())+".")
	}
	if promptDuration.IsNull() || promptDuration.IsUnknown() || !promptModeKnown {
		return
	}
	if promptMode.ValueString() == "none" {
		diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
			"Unused prompt duration",
			"data_controls.clipboard.data_out.user_prompt sets duration_minutes while mode = \"none\", "+
				"which shows no prompt.")
	} else if promptMode.ValueString() != "adminApproval" {
		diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
			"Unused prompt duration",
			"data_controls.clipboard.data_out.user_prompt.duration_minutes is the window an approval "+
				"lasts, so it applies only when mode = \"adminApproval\".")
	}
}

func validateClipboardDataIn(dataIn basetypes.ObjectValue, diags *diag.Diagnostics) {
	at := path.Root("data_controls").AtName("clipboard").AtName("data_in")
	attrs := dataIn.Attributes()
	active, _ := attrs["active"].(basetypes.BoolValue)
	action, _ := attrs["action"].(basetypes.StringValue)
	excludeOmnibox, _ := attrs["exclude_omnibox"].(basetypes.BoolValue)
	userPrompt, _ := attrs["user_prompt"].(basetypes.ObjectValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)

	if active.IsNull() || (!active.IsUnknown() && !active.ValueBool()) {
		if !action.IsNull() && !action.IsUnknown() {
			diags.AddAttributeError(at.AtName("action"), "Unused clipboard setting",
				"data_controls.clipboard.data_in.action has no effect while active = false.")
		}
		if excludeOmnibox.ValueBool() {
			diags.AddAttributeError(at.AtName("exclude_omnibox"), "Unused clipboard setting",
				"data_controls.clipboard.data_in.exclude_omnibox has no effect while active = false.")
		}
		if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
			diags.AddAttributeError(at.AtName("user_prompt"), "Unused clipboard setting",
				"data_controls.clipboard.data_in.user_prompt has no effect while active = false.")
		}
		if !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused clipboard setting",
				"data_controls.clipboard.data_in.custom_dialog_text has no effect while active = false.")
		}
		return
	}
	if !active.ValueBool() {
		return
	}

	if action.IsNull() {
		diags.AddAttributeError(at.AtName("action"), "Missing clipboard action",
			"data_controls.clipboard.data_in is active but sets no action, so it does not say what to do.")
	}
	if action.IsNull() || action.IsUnknown() {
		return
	}

	if action.ValueString() != "block" && excludeOmnibox.ValueBool() {
		diags.AddAttributeError(at.AtName("exclude_omnibox"), "Unused clipboard exclusion",
			"data_controls.clipboard.data_in.exclude_omnibox exempts the address bar from a block, so it "+
				"applies only when action = \"block\".")
	}

	if userPrompt.IsNull() || userPrompt.IsUnknown() {
		return
	}
	promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
	promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
	promptModeKnown := !promptMode.IsNull() && !promptMode.IsUnknown()

	if promptModeKnown && promptMode.ValueString() != "none" && action.ValueString() != "allow" {
		diags.AddAttributeError(at.AtName("user_prompt"), "Unused clipboard prompt",
			"data_controls.clipboard.data_in.user_prompt applies only when action = \"allow\", but it is "+
				strconv.Quote(action.ValueString())+".")
	}
	if promptDuration.IsNull() || promptDuration.IsUnknown() || !promptModeKnown {
		return
	}
	if promptMode.ValueString() == "none" {
		diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
			"Unused prompt duration",
			"data_controls.clipboard.data_in.user_prompt sets duration_minutes while mode = \"none\", "+
				"which shows no prompt.")
	} else if promptMode.ValueString() != "adminApproval" {
		diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
			"Unused prompt duration",
			"data_controls.clipboard.data_in.user_prompt.duration_minutes is the window an approval "+
				"lasts, so it applies only when mode = \"adminApproval\".")
	}
}

func validateMaliciousFileProtection(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControls.IsNull() || dataControls.IsUnknown() {
		return
	}
	control, _ := dataControls.Attributes()["malicious_file_protection"].(basetypes.ObjectValue)
	if control.IsNull() || control.IsUnknown() {
		return
	}
	at := path.Root("data_controls").AtName("malicious_file_protection")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	detectionAction, _ := attrs["detection_action"].(basetypes.StringValue)
	provider, _ := attrs["provider"].(basetypes.StringValue)
	scanConfigurationId, _ := attrs["scan_configuration_id"].(basetypes.StringValue)
	scanDownloads, _ := attrs["scan_downloads"].(basetypes.BoolValue)
	scanUploads, _ := attrs["scan_uploads"].(basetypes.BoolValue)
	blockOnScanError, _ := attrs["block_on_scan_error"].(basetypes.BoolValue)
	blockOversizedFiles, _ := attrs["block_oversized_files"].(basetypes.BoolValue)
	blockUnsupportedFileTypes, _ := attrs["block_unsupported_file_types"].(basetypes.BoolValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)

	if action.ValueString() == "disable" {
		if !detectionAction.IsNull() && !detectionAction.IsUnknown() {
			diags.AddAttributeError(at.AtName("detection_action"), "Unused control setting",
				"data_controls.malicious_file_protection.detection_action has no effect while action = \"disable\".")
		}
		if !provider.IsNull() && !provider.IsUnknown() {
			diags.AddAttributeError(at.AtName("provider"), "Unused control setting",
				"data_controls.malicious_file_protection.provider has no effect while action = \"disable\".")
		}
		if !scanConfigurationId.IsNull() && !scanConfigurationId.IsUnknown() {
			diags.AddAttributeError(at.AtName("scan_configuration_id"), "Unused control setting",
				"data_controls.malicious_file_protection.scan_configuration_id has no effect while action = \"disable\".")
		}
		if scanDownloads.ValueBool() {
			diags.AddAttributeError(at.AtName("scan_downloads"), "Unused control setting",
				"data_controls.malicious_file_protection.scan_downloads has no effect while action = \"disable\".")
		}
		if scanUploads.ValueBool() {
			diags.AddAttributeError(at.AtName("scan_uploads"), "Unused control setting",
				"data_controls.malicious_file_protection.scan_uploads has no effect while action = \"disable\".")
		}
		if blockOnScanError.ValueBool() {
			diags.AddAttributeError(at.AtName("block_on_scan_error"), "Unused control setting",
				"data_controls.malicious_file_protection.block_on_scan_error has no effect while action = \"disable\".")
		}
		if blockOversizedFiles.ValueBool() {
			diags.AddAttributeError(at.AtName("block_oversized_files"), "Unused control setting",
				"data_controls.malicious_file_protection.block_oversized_files has no effect while action = \"disable\".")
		}
		if blockUnsupportedFileTypes.ValueBool() {
			diags.AddAttributeError(at.AtName("block_unsupported_file_types"), "Unused control setting",
				"data_controls.malicious_file_protection.block_unsupported_file_types has no effect while action = \"disable\".")
		}
		if !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused control setting",
				"data_controls.malicious_file_protection.custom_dialog_text has no effect while action = \"disable\".")
		}
	}

	if action.ValueString() != "enable" {
		return
	}

	if detectionAction.IsNull() {
		diags.AddAttributeError(at.AtName("detection_action"), "Missing detection action",
			"data_controls.malicious_file_protection is enabled but sets no detection_action, so "+
				"it does not say what to do with a detection.")
	}
	if provider.IsNull() {
		diags.AddAttributeError(at.AtName("provider"), "Missing scan provider",
			"data_controls.malicious_file_protection is enabled but names no provider, so there "+
				"is nothing to scan with.")
	}
	scanDownloadsIsFalse := scanDownloads.IsNull() || (!scanDownloads.IsUnknown() && !scanDownloads.ValueBool())
	scanUploadsIsFalse := scanUploads.IsNull() || (!scanUploads.IsUnknown() && !scanUploads.ValueBool())
	if scanDownloadsIsFalse && scanUploadsIsFalse {
		diags.AddAttributeError(at, "Nothing to scan",
			"data_controls.malicious_file_protection is enabled but scans neither downloads nor "+
				"uploads. Set scan_downloads or scan_uploads to true.")
	}

	// These providers are configured outside this product, so the rule has to name the configuration.
	if !provider.IsNull() && !provider.IsUnknown() {
		providerName := provider.ValueString()
		needsProfile := providerName == "opswatMetaDefenderCore" || providerName == "yazamtech" || providerName == "votiro"
		if needsProfile && scanConfigurationId.IsNull() {
			diags.AddAttributeError(at.AtName("scan_configuration_id"), "Missing scan configuration",
				"provider "+strconv.Quote(providerName)+" is configured outside this product, so "+
					"data_controls.malicious_file_protection.scan_configuration_id has to name its "+
					"configuration.")
		}
		if !needsProfile && !scanConfigurationId.IsNull() && !scanConfigurationId.IsUnknown() {
			diags.AddAttributeError(at.AtName("scan_configuration_id"), "Unused scan configuration",
				"provider "+strconv.Quote(providerName)+" carries its own configuration, so "+
					"data_controls.malicious_file_protection.scan_configuration_id does not apply.")
		}
	}

	// detectOnly reports without stopping anything, so the block-on-* settings have nothing to act on.
	if detectionAction.ValueString() == "detectOnly" {
		if blockOnScanError.ValueBool() {
			diags.AddAttributeError(at.AtName("block_on_scan_error"), "Blocking under detect-only",
				"data_controls.malicious_file_protection.block_on_scan_error blocks a file, but "+
					"detection_action = \"detectOnly\" only reports.")
		}
		if blockOversizedFiles.ValueBool() {
			diags.AddAttributeError(at.AtName("block_oversized_files"), "Blocking under detect-only",
				"data_controls.malicious_file_protection.block_oversized_files blocks a file, but "+
					"detection_action = \"detectOnly\" only reports.")
		}
		if blockUnsupportedFileTypes.ValueBool() {
			diags.AddAttributeError(at.AtName("block_unsupported_file_types"), "Blocking under detect-only",
				"data_controls.malicious_file_protection.block_unsupported_file_types blocks a file, but "+
					"detection_action = \"detectOnly\" only reports.")
		}
	}
}

// Unlike a login prompt, "0" is a legal window here.
func validateScreenshot(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControls.IsNull() || dataControls.IsUnknown() {
		return
	}
	control, _ := dataControls.Attributes()["screenshot"].(basetypes.ObjectValue)
	if control.IsNull() || control.IsUnknown() {
		return
	}
	at := path.Root("data_controls").AtName("screenshot")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	userPrompt, _ := attrs["user_prompt"].(basetypes.ObjectValue)
	allowBrowserSnippingTool, _ := attrs["allow_browser_snipping_tool"].(basetypes.BoolValue)
	allowSpecificScreenShareApps, _ := attrs["allow_specific_screen_share_apps"].(basetypes.BoolValue)
	allowedApplicationIds, _ := attrs["allowed_application_ids"].(basetypes.ListValue)

	actionKnown := !action.IsNull() && !action.IsUnknown()

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		if actionKnown && action.ValueString() != "allow" {
			diags.AddAttributeError(at.AtName("user_prompt"), "Unused prompt",
				"data_controls.screenshot.user_prompt applies only when action = \"allow\", but it is "+
					strconv.Quote(action.ValueString())+".")
		}
		promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
		promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
		if !promptDuration.IsNull() && !promptDuration.IsUnknown() &&
			!promptMode.IsNull() && !promptMode.IsUnknown() && promptMode.ValueString() != "adminApproval" {
			diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
				"Unused prompt duration",
				"data_controls.screenshot.user_prompt.duration_minutes is the window an approval "+
					"lasts, so it applies only when mode = \"adminApproval\"; it is "+
					strconv.Quote(promptMode.ValueString())+".")
		}
	}

	if !actionKnown {
		return
	}

	if action.ValueString() != "allowSpecific" {
		if allowBrowserSnippingTool.ValueBool() {
			diags.AddAttributeError(at.AtName("allow_browser_snipping_tool"), "Unused screenshot exception",
				"data_controls.screenshot.allow_browser_snipping_tool carves out an exception, so it applies only "+
					"when action = \"allowSpecific\"; it is "+strconv.Quote(action.ValueString())+".")
		}
		if allowSpecificScreenShareApps.ValueBool() {
			diags.AddAttributeError(at.AtName("allow_specific_screen_share_apps"), "Unused screenshot exception",
				"data_controls.screenshot.allow_specific_screen_share_apps carves out an exception, so it applies only "+
					"when action = \"allowSpecific\"; it is "+strconv.Quote(action.ValueString())+".")
		}
		if !allowedApplicationIds.IsUnknown() && len(allowedApplicationIds.Elements()) > 0 {
			diags.AddAttributeError(at.AtName("allowed_application_ids"), "Unused screenshot exception",
				"data_controls.screenshot.allowed_application_ids applies only when action = "+
					"\"allowSpecific\"; it is "+strconv.Quote(action.ValueString())+".")
		}
		return
	}

	snippingIsFalse := allowBrowserSnippingTool.IsNull() ||
		(!allowBrowserSnippingTool.IsUnknown() && !allowBrowserSnippingTool.ValueBool())
	shareAppsIsFalse := allowSpecificScreenShareApps.IsNull() ||
		(!allowSpecificScreenShareApps.IsUnknown() && !allowSpecificScreenShareApps.ValueBool())
	if snippingIsFalse && shareAppsIsFalse {
		diags.AddAttributeError(at, "No screenshot exception",
			"data_controls.screenshot sets action = \"allowSpecific\" but carves out no "+
				"exception, which is the same as blocking. Set allow_browser_snipping_tool or "+
				"allow_specific_screen_share_apps to true.")
	}
	if allowSpecificScreenShareApps.ValueBool() && !allowedApplicationIds.IsUnknown() && len(allowedApplicationIds.Elements()) == 0 {
		diags.AddAttributeError(at.AtName("allowed_application_ids"), "Missing allowed applications",
			"data_controls.screenshot allows specific screen-share apps but names none.")
	}
}

func validateWatermarking(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControls.IsNull() || dataControls.IsUnknown() {
		return
	}
	control, _ := dataControls.Attributes()["webpage_watermarking"].(basetypes.ObjectValue)
	if control.IsNull() || control.IsUnknown() {
		return
	}
	at := path.Root("data_controls").AtName("webpage_watermarking")
	action, _ := control.Attributes()["action"].(basetypes.StringValue)
	settings, _ := control.Attributes()["settings"].(basetypes.ObjectValue)

	if action.ValueString() == "disable" && !settings.IsNull() && !settings.IsUnknown() {
		diags.AddAttributeError(at.AtName("settings"), "Unused watermark settings",
			"data_controls.webpage_watermarking.settings style a watermark that action = "+
				"\"disable\" does not draw.")
	}

	if settings.IsNull() || settings.IsUnknown() {
		return
	}
	logo, _ := settings.Attributes()["show_company_logo"].(basetypes.BoolValue)
	text, _ := settings.Attributes()["show_text_details"].(basetypes.BoolValue)
	qr, _ := settings.Attributes()["show_qr_code"].(basetypes.BoolValue)
	if logo.IsUnknown() || text.IsUnknown() || qr.IsUnknown() {
		return
	}

	// The API reads these against the stored rule, so only the case wrong on the configuration alone is reported.
	if !logo.IsNull() && !text.IsNull() && !qr.IsNull() && !logo.ValueBool() && !text.ValueBool() && !qr.ValueBool() {
		diags.AddAttributeError(at.AtName("settings"), "Watermark shows nothing",
			"data_controls.webpage_watermarking.settings turn off show_company_logo, "+
				"show_text_details and show_qr_code, leaving an empty watermark. Set at least one.")
	}
}

func validateDataMasking(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControls.IsNull() || dataControls.IsUnknown() {
		return
	}
	control, _ := dataControls.Attributes()["webpage_data_masking"].(basetypes.ObjectValue)
	if control.IsNull() || control.IsUnknown() {
		return
	}
	at := path.Root("data_controls").AtName("webpage_data_masking")
	attrs := control.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	maskType, _ := attrs["mask_type"].(basetypes.StringValue)
	visibleCharacterCount, _ := attrs["visible_character_count"].(basetypes.StringValue)
	userPrompt, _ := attrs["user_prompt"].(basetypes.ObjectValue)

	if action.ValueString() == "disable" {
		if !maskType.IsNull() && !maskType.IsUnknown() {
			diags.AddAttributeError(at.AtName("mask_type"), "Unused control setting",
				"data_controls.webpage_data_masking.mask_type has no effect while action = \"disable\".")
		}
		if !visibleCharacterCount.IsNull() && !visibleCharacterCount.IsUnknown() {
			diags.AddAttributeError(at.AtName("visible_character_count"), "Unused control setting",
				"data_controls.webpage_data_masking.visible_character_count has no effect while action = \"disable\".")
		}
		if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
			diags.AddAttributeError(at.AtName("user_prompt"), "Unused control setting",
				"data_controls.webpage_data_masking.user_prompt has no effect while action = \"disable\".")
		}
	}

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		if !action.IsNull() && !action.IsUnknown() && action.ValueString() != "enable" {
			diags.AddAttributeError(at.AtName("user_prompt"), "Unused prompt",
				"data_controls.webpage_data_masking.user_prompt applies only when action = \"enable\", but it is "+
					strconv.Quote(action.ValueString())+".")
		}
		promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
		promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
		if !promptDuration.IsNull() && !promptDuration.IsUnknown() &&
			!promptMode.IsNull() && !promptMode.IsUnknown() && promptMode.ValueString() != "adminApproval" {
			diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
				"Unused prompt duration",
				"data_controls.webpage_data_masking.user_prompt.duration_minutes is the window an approval "+
					"lasts, so it applies only when mode = \"adminApproval\"; it is "+
					strconv.Quote(promptMode.ValueString())+".")
		}
	}

	if action.ValueString() == "disable" {
		return
	}
	if visibleCharacterCount.IsNull() || visibleCharacterCount.IsUnknown() {
		return
	}
	if maskType.IsNull() {
		diags.AddAttributeError(at.AtName("visible_character_count"), "Visible characters without a mask type",
			"data_controls.webpage_data_masking.visible_character_count says how much of a value "+
				"to leave showing, so it needs mask_type = \"showFirst\" or \"showLast\".")
	}
	if maskType.ValueString() == "maskAll" {
		diags.AddAttributeError(at.AtName("visible_character_count"), "Visible characters under maskAll",
			"data_controls.webpage_data_masking.mask_type = \"maskAll\" hides the whole value, so "+
				"visible_character_count has nothing to leave showing.")
	}
}

func validateSimpleControls(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControls.IsNull() || dataControls.IsUnknown() {
		return
	}
	attrs := dataControls.Attributes()

	typingGuard, _ := attrs["typing_guard"].(basetypes.ObjectValue)
	if !typingGuard.IsNull() && !typingGuard.IsUnknown() {
		at := path.Root("data_controls").AtName("typing_guard")
		action, _ := typingGuard.Attributes()["action"].(basetypes.StringValue)
		userPrompt, _ := typingGuard.Attributes()["user_prompt"].(basetypes.ObjectValue)
		customDialogText, _ := typingGuard.Attributes()["custom_dialog_text"].(basetypes.ObjectValue)

		if action.ValueString() == "disable" && !userPrompt.IsNull() && !userPrompt.IsUnknown() {
			diags.AddAttributeError(at.AtName("user_prompt"), "Unused control setting",
				"data_controls.typing_guard.user_prompt has no effect while action = \"disable\".")
		}
		if action.ValueString() == "disable" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused control setting",
				"data_controls.typing_guard.custom_dialog_text has no effect while action = \"disable\".")
		}

		if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
			if !action.IsNull() && !action.IsUnknown() && action.ValueString() != "enable" {
				diags.AddAttributeError(at.AtName("user_prompt"), "Unused prompt",
					"data_controls.typing_guard.user_prompt applies only when action = \"enable\", but it is "+
						strconv.Quote(action.ValueString())+".")
			}
			promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
			promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
			if !promptDuration.IsNull() && !promptDuration.IsUnknown() &&
				!promptMode.IsNull() && !promptMode.IsUnknown() && promptMode.ValueString() != "adminApproval" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"data_controls.typing_guard.user_prompt.duration_minutes is the window an approval "+
						"lasts, so it applies only when mode = \"adminApproval\"; it is "+
						strconv.Quote(promptMode.ValueString())+".")
			}
		}
	}

	readOnlyWebpage, _ := attrs["read_only_webpage"].(basetypes.ObjectValue)
	if !readOnlyWebpage.IsNull() && !readOnlyWebpage.IsUnknown() {
		at := path.Root("data_controls").AtName("read_only_webpage")
		action, _ := readOnlyWebpage.Attributes()["action"].(basetypes.StringValue)
		allowLoginForms, _ := readOnlyWebpage.Attributes()["allow_login_forms"].(basetypes.BoolValue)
		customDialogText, _ := readOnlyWebpage.Attributes()["custom_dialog_text"].(basetypes.ObjectValue)

		if action.ValueString() == "disable" && allowLoginForms.ValueBool() {
			diags.AddAttributeError(at.AtName("allow_login_forms"), "Unused control setting",
				"data_controls.read_only_webpage.allow_login_forms has no effect while action = \"disable\".")
		}
		if action.ValueString() == "disable" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused control setting",
				"data_controls.read_only_webpage.custom_dialog_text has no effect while action = \"disable\".")
		}
	}

	livePageScanning, _ := attrs["live_page_scanning"].(basetypes.ObjectValue)
	if !livePageScanning.IsNull() && !livePageScanning.IsUnknown() {
		at := path.Root("data_controls").AtName("live_page_scanning")
		action, _ := livePageScanning.Attributes()["action"].(basetypes.StringValue)
		customDialogText, _ := livePageScanning.Attributes()["custom_dialog_text"].(basetypes.ObjectValue)

		if action.ValueString() == "disable" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused control setting",
				"data_controls.live_page_scanning.custom_dialog_text has no effect while action = \"disable\".")
		}
	}

	printControl, _ := attrs["print"].(basetypes.ObjectValue)
	if !printControl.IsNull() && !printControl.IsUnknown() {
		at := path.Root("data_controls").AtName("print")
		action, _ := printControl.Attributes()["action"].(basetypes.StringValue)
		userPrompt, _ := printControl.Attributes()["user_prompt"].(basetypes.ObjectValue)

		if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
			if !action.IsNull() && !action.IsUnknown() && action.ValueString() != "allow" {
				diags.AddAttributeError(at.AtName("user_prompt"), "Unused prompt",
					"data_controls.print.user_prompt applies only when action = \"allow\", but it is "+
						strconv.Quote(action.ValueString())+".")
			}
			promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
			promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
			if !promptDuration.IsNull() && !promptDuration.IsUnknown() &&
				!promptMode.IsNull() && !promptMode.IsUnknown() && promptMode.ValueString() != "adminApproval" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"data_controls.print.user_prompt.duration_minutes is the window an approval "+
						"lasts, so it applies only when mode = \"adminApproval\"; it is "+
						strconv.Quote(promptMode.ValueString())+".")
			}
		}
	}

	// A dialog explains a block, so an allow has nothing to explain.
	genAiPrompt, _ := attrs["gen_aiprompt"].(basetypes.ObjectValue)
	if !genAiPrompt.IsNull() && !genAiPrompt.IsUnknown() {
		action, _ := genAiPrompt.Attributes()["action"].(basetypes.StringValue)
		customDialogText, _ := genAiPrompt.Attributes()["custom_dialog_text"].(basetypes.ObjectValue)
		if action.ValueString() == "allow" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(path.Root("data_controls").AtName("gen_aiprompt").AtName("custom_dialog_text"),
				"Unused dialog text",
				"data_controls.gen_aiprompt.custom_dialog_text explains a block, but action = \"allow\".")
		}
	}

	// selectors name the page elements to remove, so enable needs them and disable ignores them.
	webUserInteraction, _ := attrs["web_user_interaction"].(basetypes.ObjectValue)
	if !webUserInteraction.IsNull() && !webUserInteraction.IsUnknown() {
		at := path.Root("data_controls").AtName("web_user_interaction")
		action, _ := webUserInteraction.Attributes()["action"].(basetypes.StringValue)
		selectors, _ := webUserInteraction.Attributes()["selectors"].(basetypes.ListValue)
		if action.ValueString() == "enable" && !selectors.IsUnknown() && len(selectors.Elements()) == 0 {
			diags.AddAttributeError(at.AtName("selectors"), "Missing selectors",
				"data_controls.web_user_interaction is enabled but names no selectors, so it "+
					"removes nothing.")
		}
		if action.ValueString() == "disable" && !selectors.IsUnknown() && len(selectors.Elements()) > 0 {
			diags.AddAttributeError(at.AtName("selectors"), "Unused selectors",
				"data_controls.web_user_interaction names selectors while action = \"disable\".")
		}
	}
}

// cloud_storage_provider names where a saved file goes, so it only exists on the download side.
func validateFileDownload(fileProtection basetypes.ObjectValue, diags *diag.Diagnostics) {
	if fileProtection.IsNull() || fileProtection.IsUnknown() {
		return
	}
	fileDownload, _ := fileProtection.Attributes()["file_download"].(basetypes.ObjectValue)
	if fileDownload.IsNull() || fileDownload.IsUnknown() {
		return
	}
	at := path.Root("data_controls").AtName("file_protection").AtName("file_download")
	attrs := fileDownload.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	cloudStorageProvider, _ := attrs["cloud_storage_provider"].(basetypes.StringValue)
	beforeDownload, _ := attrs["before_download"].(basetypes.ObjectValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)

	actionKnown := !action.IsNull() && !action.IsUnknown()

	if actionKnown && action.ValueString() == "saveToOrganizationStorage" && cloudStorageProvider.IsNull() {
		diags.AddAttributeError(at.AtName("cloud_storage_provider"), "Missing storage provider",
			"data_controls.file_protection.file_download saves to organization storage but names no "+
				"cloud_storage_provider, so there is nowhere to save to.")
	}
	if actionKnown && action.ValueString() != "saveToOrganizationStorage" &&
		!cloudStorageProvider.IsNull() && !cloudStorageProvider.IsUnknown() {
		diags.AddAttributeError(at.AtName("cloud_storage_provider"), "Unused storage provider",
			"data_controls.file_protection.file_download.cloud_storage_provider applies only when action = "+
				"\"saveToOrganizationStorage\"; it is "+strconv.Quote(action.ValueString())+".")
	}

	promptActive := false
	if !beforeDownload.IsNull() && !beforeDownload.IsUnknown() {
		userPrompt, _ := beforeDownload.Attributes()["user_prompt"].(basetypes.ObjectValue)
		if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
			promptAt := at.AtName("before_download").AtName("user_prompt")
			promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
			promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
			promptModeKnown := !promptMode.IsNull() && !promptMode.IsUnknown()
			if promptModeKnown && promptMode.ValueString() != "none" {
				promptActive = true
			}
			if !promptDuration.IsNull() && !promptDuration.IsUnknown() && promptModeKnown {
				if promptMode.ValueString() == "none" {
					diags.AddAttributeError(promptAt.AtName("duration_minutes"), "Unused prompt duration",
						"data_controls.file_protection.file_download.before_download.user_prompt sets duration_minutes while "+
							"mode = \"none\", which shows no prompt.")
				} else if promptMode.ValueString() != "adminApproval" {
					diags.AddAttributeError(promptAt.AtName("duration_minutes"), "Unused prompt duration",
						"data_controls.file_protection.file_download.before_download.user_prompt.duration_minutes is the window "+
							"an approval lasts, so it applies only when mode = \"adminApproval\".")
				}
			}
		}
	}

	if !actionKnown {
		return
	}
	if action.ValueString() == "block" && promptActive {
		diags.AddAttributeError(at.AtName("before_download").AtName("user_prompt"), "Prompt on a blocked transfer",
			"data_controls.file_protection.file_download.before_download.user_prompt asks before the transfer, but action = "+
				"\"block\" stops it outright.")
	}
	// The dialog is shown when a transfer is stopped, or alongside a prompt.
	if !customDialogText.IsNull() && !customDialogText.IsUnknown() && action.ValueString() != "block" && !promptActive {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused dialog text",
			"data_controls.file_protection.file_download.custom_dialog_text is shown when a transfer is blocked or "+
				"prompted, but action = "+strconv.Quote(action.ValueString())+" and no prompt is configured.")
	}
}

func validateFileUpload(fileProtection basetypes.ObjectValue, diags *diag.Diagnostics) {
	if fileProtection.IsNull() || fileProtection.IsUnknown() {
		return
	}
	fileUpload, _ := fileProtection.Attributes()["file_upload"].(basetypes.ObjectValue)
	if fileUpload.IsNull() || fileUpload.IsUnknown() {
		return
	}
	at := path.Root("data_controls").AtName("file_protection").AtName("file_upload")
	attrs := fileUpload.Attributes()
	action, _ := attrs["action"].(basetypes.StringValue)
	beforeUpload, _ := attrs["before_upload"].(basetypes.ObjectValue)
	customDialogText, _ := attrs["custom_dialog_text"].(basetypes.ObjectValue)

	promptActive := false
	if !beforeUpload.IsNull() && !beforeUpload.IsUnknown() {
		userPrompt, _ := beforeUpload.Attributes()["user_prompt"].(basetypes.ObjectValue)
		if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
			promptAt := at.AtName("before_upload").AtName("user_prompt")
			promptMode, _ := userPrompt.Attributes()["mode"].(basetypes.StringValue)
			promptDuration, _ := userPrompt.Attributes()["duration_minutes"].(basetypes.StringValue)
			promptModeKnown := !promptMode.IsNull() && !promptMode.IsUnknown()
			if promptModeKnown && promptMode.ValueString() != "none" {
				promptActive = true
			}
			if !promptDuration.IsNull() && !promptDuration.IsUnknown() && promptModeKnown {
				if promptMode.ValueString() == "none" {
					diags.AddAttributeError(promptAt.AtName("duration_minutes"), "Unused prompt duration",
						"data_controls.file_protection.file_upload.before_upload.user_prompt sets duration_minutes while "+
							"mode = \"none\", which shows no prompt.")
				} else if promptMode.ValueString() != "adminApproval" {
					diags.AddAttributeError(promptAt.AtName("duration_minutes"), "Unused prompt duration",
						"data_controls.file_protection.file_upload.before_upload.user_prompt.duration_minutes is the window "+
							"an approval lasts, so it applies only when mode = \"adminApproval\".")
				}
			}
		}
	}

	if action.IsNull() || action.IsUnknown() {
		return
	}
	if action.ValueString() == "block" && promptActive {
		diags.AddAttributeError(at.AtName("before_upload").AtName("user_prompt"), "Prompt on a blocked transfer",
			"data_controls.file_protection.file_upload.before_upload.user_prompt asks before the transfer, but action = "+
				"\"block\" stops it outright.")
	}
	if !customDialogText.IsNull() && !customDialogText.IsUnknown() && action.ValueString() != "block" && !promptActive {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused dialog text",
			"data_controls.file_protection.file_upload.custom_dialog_text is shown when a transfer is blocked or "+
				"prompted, but action = "+strconv.Quote(action.ValueString())+" and no prompt is configured.")
	}
}
