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
// Unknown is never a violation: it may yet resolve to a compliant value. A false
// boolean counts as set, because the API rejects false wherever it rejects true.
//
// Every object is converted to its generated typed value before it is read, so
// attribute names are checked by the compiler and a schema mismatch is an error.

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
	validateTenantConditions(ctx, applications, &resp.Diagnostics)
	validateApplicationSegments(ctx, applications, &resp.Diagnostics)

	loginControls, d := config.LoginControls.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateLoginControls(ctx, loginControls, &resp.Diagnostics)
	validateFormLogin(ctx, loginControls, &resp.Diagnostics)
	validateIdpLogin(ctx, loginControls, &resp.Diagnostics)
	validateSocialLogin(ctx, loginControls, &resp.Diagnostics)
	validatePasskeyLogin(ctx, loginControls, &resp.Diagnostics)

	dataControls, d := config.DataControls.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateDataControls(ctx, dataControls, &resp.Diagnostics)
	validateClipboard(ctx, dataControls, &resp.Diagnostics)
	validateMaliciousFileProtection(ctx, dataControls, &resp.Diagnostics)
	validateScreenshot(ctx, dataControls, &resp.Diagnostics)
	validateWatermarking(ctx, dataControls, &resp.Diagnostics)
	validateDataMasking(ctx, dataControls, &resp.Diagnostics)
	validateSimpleControls(ctx, dataControls, &resp.Diagnostics)

	access, d := config.Access.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateAccess(ctx, access, &resp.Diagnostics)

	tracking, d := config.Tracking.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if d.HasError() {
		return
	}
	validateTracking(ctx, tracking, dataControls, access, &resp.Diagnostics)

	validatePrelogin(ctx, config.AuthenticationState, config.Mode, scope, applications, access,
		loginControls, dataControls, tracking, &resp.Diagnostics)
}

// --- empty blocks -----------------------------------------------------------

func validateLoginControls(ctx context.Context, loginControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControlsObject.IsNull() || loginControlsObject.IsUnknown() {
		return
	}
	loginControls, d := gen.NewLoginControlsValue(gen.LoginControlsValue{}.AttributeTypes(ctx), loginControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	// An unknown control may yet be configured, so only null counts as missing.
	if loginControls.FormLogin.IsNull() &&
		loginControls.IdpLogin.IsNull() &&
		loginControls.PasskeyLogin.IsNull() &&
		loginControls.SocialLogin.IsNull() {
		diags.AddAttributeError(path.Root("login_controls"), "Empty login controls",
			"login_controls is set but configures no control. Remove the block, or "+
				"configure at least one of form_login, idp_login, passkey_login or social_login.")
	}
}

func validateDataControls(ctx context.Context, dataControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControlsObject.IsNull() || dataControlsObject.IsUnknown() {
		return
	}
	dataControls, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	// dlp_profile_id names a profile rather than being a control, so it does not count.
	if dataControls.Camera.IsNull() &&
		dataControls.Clipboard.IsNull() &&
		dataControls.DeveloperToolsOnWebPages.IsNull() &&
		dataControls.FileProtection.IsNull() &&
		dataControls.GenAiprompt.IsNull() &&
		dataControls.LivePageScanning.IsNull() &&
		dataControls.MaliciousFileProtection.IsNull() &&
		dataControls.Microphone.IsNull() &&
		dataControls.Print.IsNull() &&
		dataControls.ReadOnlyWebpage.IsNull() &&
		dataControls.Screenshot.IsNull() &&
		dataControls.TypingGuard.IsNull() &&
		dataControls.WebUserInteraction.IsNull() &&
		dataControls.WebpageDataMasking.IsNull() &&
		dataControls.WebpageWatermarking.IsNull() {
		diags.AddAttributeError(path.Root("data_controls"), "Empty data controls",
			"data_controls is set but configures no control. Remove the block, or configure "+
				"at least one control.\n\ndlp_profile_id on its own is not enough: it selects a "+
				"data profile for the controls to use, so it has to accompany one.")
	}

	if dataControls.FileProtection.IsNull() || dataControls.FileProtection.IsUnknown() {
		return
	}
	fileProtection, d := gen.NewFileProtectionValue(gen.FileProtectionValue{}.AttributeTypes(ctx), dataControls.FileProtection.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if fileProtection.FileDownload.IsNull() && fileProtection.FileUpload.IsNull() {
		diags.AddAttributeError(path.Root("data_controls").AtName("file_protection"), "Empty file protection",
			"data_controls.file_protection is set but configures neither direction. Remove the "+
				"block, or configure file_download, file_upload, or both.")
	}

	validateFileDownloadTypeFilter(ctx, dataControls.FileProtection, diags)
	validateFileUploadTypeFilter(ctx, dataControls.FileProtection, diags)
	validateFileDownload(ctx, dataControls.FileProtection, diags)
	validateFileUpload(ctx, dataControls.FileProtection, diags)
}

func validateFileDownloadTypeFilter(ctx context.Context, fileProtectionObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if fileProtectionObject.IsNull() || fileProtectionObject.IsUnknown() {
		return
	}
	fileProtection, d := gen.NewFileProtectionValue(gen.FileProtectionValue{}.AttributeTypes(ctx), fileProtectionObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if fileProtection.FileDownload.IsNull() || fileProtection.FileDownload.IsUnknown() {
		return
	}
	fileDownload, d := gen.NewFileDownloadValue(gen.FileDownloadValue{}.AttributeTypes(ctx), fileProtection.FileDownload.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if fileDownload.FileTypeFilter.IsNull() || fileDownload.FileTypeFilter.IsUnknown() {
		return
	}
	filter, d := gen.NewFileTypeFilterValue(gen.FileTypeFilterValue{}.AttributeTypes(ctx), fileDownload.FileTypeFilter.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	if filter.PredefinedTypes.IsNull() && filter.CustomExtensions.IsNull() {
		diags.AddAttributeError(
			path.Root("data_controls").AtName("file_protection").AtName("file_download").AtName("file_type_filter"),
			"Empty file type filter",
			"data_controls.file_protection.file_download.file_type_filter names no file types. "+
				"Configure predefined_types, custom_extensions, or both.")
	}
}

func validateFileUploadTypeFilter(ctx context.Context, fileProtectionObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if fileProtectionObject.IsNull() || fileProtectionObject.IsUnknown() {
		return
	}
	fileProtection, d := gen.NewFileProtectionValue(gen.FileProtectionValue{}.AttributeTypes(ctx), fileProtectionObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if fileProtection.FileUpload.IsNull() || fileProtection.FileUpload.IsUnknown() {
		return
	}
	fileUpload, d := gen.NewFileUploadValue(gen.FileUploadValue{}.AttributeTypes(ctx), fileProtection.FileUpload.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if fileUpload.FileTypeFilter_.IsNull() || fileUpload.FileTypeFilter_.IsUnknown() {
		return
	}
	filter, d := gen.NewFileTypeFilter_Value(gen.FileTypeFilter_Value{}.AttributeTypes(ctx), fileUpload.FileTypeFilter_.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	if filter.PredefinedTypes.IsNull() && filter.CustomExtensions.IsNull() {
		diags.AddAttributeError(
			path.Root("data_controls").AtName("file_protection").AtName("file_upload").AtName("file_type_filter"),
			"Empty file type filter",
			"data_controls.file_protection.file_upload.file_type_filter names no file types. "+
				"Configure predefined_types, custom_extensions, or both.")
	}
}

func validateTenantConditions(ctx context.Context, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applicationsObject.IsNull() || applicationsObject.IsUnknown() {
		return
	}
	applications, d := gen.NewApplicationsValue(gen.ApplicationsValue{}.AttributeTypes(ctx), applicationsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if applications.TenantConditions.IsNull() || applications.TenantConditions.IsUnknown() {
		return
	}
	tenantConditions, d := gen.NewTenantConditionsValue(gen.TenantConditionsValue{}.AttributeTypes(ctx), applications.TenantConditions.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	if tenantConditions.Aws.IsNull() &&
		tenantConditions.Claudeai.IsNull() &&
		tenantConditions.Github.IsNull() &&
		tenantConditions.Google.IsNull() &&
		tenantConditions.GoogleCloudConsole.IsNull() &&
		tenantConditions.Microsoft365.IsNull() &&
		tenantConditions.Openai.IsNull() &&
		tenantConditions.Slack.IsNull() {
		diags.AddAttributeError(path.Root("applications").AtName("tenant_conditions"), "Empty tenant conditions",
			"applications.tenant_conditions is set but names no provider. Remove the block, or "+
				"configure at least one of aws, claudeai, github, google, google_cloud_console, "+
				"microsoft365, openai or slack.")
	}
}

// --- applications -------------------------------------------------------------

// Not RequiredTogether: access_mode is always set, which would demand specific on every segment.
func validateApplicationSegments(ctx context.Context, applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	validateSaasSegment(ctx, applications, diags)
	validatePrivateSegment(ctx, applications, diags)
	validateNonWebSegment(ctx, applications, diags)
	validateLocalDesktopSegment(ctx, applications, diags)
	validateApplicationGroupsSegment(ctx, applications, diags)
}

func validateSaasSegment(ctx context.Context, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applicationsObject.IsNull() || applicationsObject.IsUnknown() {
		return
	}
	applications, d := gen.NewApplicationsValue(gen.ApplicationsValue{}.AttributeTypes(ctx), applicationsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if applications.Saas.IsNull() || applications.Saas.IsUnknown() {
		return
	}
	saas, d := gen.NewSaasValue(gen.SaasValue{}.AttributeTypes(ctx), applications.Saas.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("applications").AtName("saas")
	accessMode := saas.AccessMode
	specific := saas.Specific____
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

func validatePrivateSegment(ctx context.Context, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applicationsObject.IsNull() || applicationsObject.IsUnknown() {
		return
	}
	applications, d := gen.NewApplicationsValue(gen.ApplicationsValue{}.AttributeTypes(ctx), applicationsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if applications.Private.IsNull() || applications.Private.IsUnknown() {
		return
	}
	private, d := gen.NewPrivateValue(gen.PrivateValue{}.AttributeTypes(ctx), applications.Private.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("applications").AtName("private")
	accessMode := private.AccessMode
	specific := private.Specific___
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

func validateNonWebSegment(ctx context.Context, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applicationsObject.IsNull() || applicationsObject.IsUnknown() {
		return
	}
	applications, d := gen.NewApplicationsValue(gen.ApplicationsValue{}.AttributeTypes(ctx), applicationsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if applications.NonWeb.IsNull() || applications.NonWeb.IsUnknown() {
		return
	}
	nonWeb, d := gen.NewNonWebValue(gen.NonWebValue{}.AttributeTypes(ctx), applications.NonWeb.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("applications").AtName("non_web")
	accessMode := nonWeb.AccessMode
	specific := nonWeb.Specific__
	allowManualConnection := nonWeb.AllowManualConnection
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

func validateLocalDesktopSegment(ctx context.Context, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applicationsObject.IsNull() || applicationsObject.IsUnknown() {
		return
	}
	applications, d := gen.NewApplicationsValue(gen.ApplicationsValue{}.AttributeTypes(ctx), applicationsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if applications.LocalDesktop.IsNull() || applications.LocalDesktop.IsUnknown() {
		return
	}
	localDesktop, d := gen.NewLocalDesktopValue(gen.LocalDesktopValue{}.AttributeTypes(ctx), applications.LocalDesktop.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("applications").AtName("local_desktop")
	accessMode := localDesktop.AccessMode
	specific := localDesktop.Specific_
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

func validateApplicationGroupsSegment(ctx context.Context, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applicationsObject.IsNull() || applicationsObject.IsUnknown() {
		return
	}
	applications, d := gen.NewApplicationsValue(gen.ApplicationsValue{}.AttributeTypes(ctx), applicationsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if applications.ApplicationGroups.IsNull() || applications.ApplicationGroups.IsUnknown() {
		return
	}
	applicationGroups, d := gen.NewApplicationGroupsValue(gen.ApplicationGroupsValue{}.AttributeTypes(ctx), applications.ApplicationGroups.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("applications").AtName("application_groups")
	accessMode := applicationGroups.AccessMode
	specific := applicationGroups.Specific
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

func validateAccess(ctx context.Context, accessObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if accessObject.IsNull() || accessObject.IsUnknown() {
		return
	}
	access, d := gen.NewAccessValue(gen.AccessValue{}.AttributeTypes(ctx), accessObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("access")
	action := access.Action
	userPrompt := access.UserPrompt
	customDialogText := access.CustomDialogText
	enforceRedirect := access.EnforceRedirect
	enforceRedirectDialogText := access.EnforceRedirectDialogText
	authenticationDurationMinutes := access.AuthenticationDurationMinutes
	mfaRequired := access.MfaRequired
	openInPrismaBrowser := access.OpenInPrismaBrowser
	addressBarLabel := access.AddressBarLabel
	customLabel := access.CustomLabel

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
		prompt, d := gen.NewUserPromptValue(gen.UserPromptValue{}.AttributeTypes(ctx), userPrompt.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if prompt.Mode.ValueString() == "none" && !prompt.DurationMinutes.IsNull() && !prompt.DurationMinutes.IsUnknown() {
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
		browser, d := gen.NewOpenInPrismaBrowserValue(gen.OpenInPrismaBrowserValue{}.AttributeTypes(ctx), openInPrismaBrowser.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		redirect := browser.RedirectToPrismaBrowser
		redirectIsFalse := redirect.IsNull() || (!redirect.IsUnknown() && !redirect.ValueBool())
		if browser.AutoRedirectToPrismaBrowser.ValueBool() && redirectIsFalse {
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
func validateTracking(ctx context.Context, trackingObject, dataControlsObject, accessObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if trackingObject.IsNull() || trackingObject.IsUnknown() {
		return
	}
	tracking, d := gen.NewTrackingValue(gen.TrackingValue{}.AttributeTypes(ctx), trackingObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("tracking")
	logLevel := tracking.LogLevel
	sessionRecording := tracking.SessionRecording
	shouldLogQueryParams := tracking.ShouldLogQueryParams
	evidenceType := tracking.EvidenceType
	shouldLogGenAiPrompt := tracking.ShouldLogGenAiPrompt
	dataSnippet := tracking.DataSnippet
	evidenceStorage := tracking.EvidenceStorage

	levelKnown := !logLevel.IsNull() && !logLevel.IsUnknown()
	level := logLevel.ValueString()

	if level == "off" && sessionRecording.ValueBool() {
		diags.AddAttributeError(at.AtName("log_level"), "Session recording without logging",
			"tracking sets session_recording = true while log_level = \"off\". Recording a session "+
				"is a form of logging, so the rule would record nothing.")
	}

	if levelKnown && level != "on" && !shouldLogQueryParams.IsNull() && !shouldLogQueryParams.IsUnknown() {
		diags.AddAttributeError(at.AtName("should_log_query_params"), "Unused tracking setting",
			"tracking.should_log_query_params applies only when log_level is \"on\", but log_level is "+
				strconv.Quote(level)+".")
	}
	if levelKnown && level != "enhanced" && !evidenceType.IsNull() && !evidenceType.IsUnknown() {
		diags.AddAttributeError(at.AtName("evidence_type"), "Unused tracking setting",
			"tracking.evidence_type applies only when log_level is \"enhanced\", but log_level is "+
				strconv.Quote(level)+".")
	}
	if levelKnown && level != "on" && level != "enhanced" && !shouldLogGenAiPrompt.IsNull() && !shouldLogGenAiPrompt.IsUnknown() {
		diags.AddAttributeError(at.AtName("should_log_gen_ai_prompt"), "Unused tracking setting",
			"tracking.should_log_gen_ai_prompt applies only when log_level is \"on\" or \"enhanced\", "+
				"but log_level is "+strconv.Quote(level)+".")
	}
	// The exception: the API accepts these two as false at every level, and falsebooleans.go restores the false.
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
	genAiPromptMissing := dataControlsObject.IsNull()
	dlpProfileMissing := dataControlsObject.IsNull()
	if !dataControlsObject.IsNull() && !dataControlsObject.IsUnknown() {
		dataControls, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsObject.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		genAiPromptMissing = dataControls.GenAiprompt.IsNull()
		dlpProfileMissing = dataControls.DlpProfileId.IsNull()
	}

	if !shouldLogGenAiPrompt.IsNull() && !shouldLogGenAiPrompt.IsUnknown() && genAiPromptMissing {
		diags.AddAttributeError(at.AtName("should_log_gen_ai_prompt"), "Missing GenAI prompt control",
			"tracking.should_log_gen_ai_prompt logs the prompts the gen_aiprompt data control "+
				"inspects, so it needs data_controls.gen_aiprompt to be configured.")
	}

	// Captured content only exists when something scans for it and the request was not blocked.
	if !dataSnippet.ValueBool() && !evidenceStorage.ValueBool() {
		return
	}
	if !accessObject.IsNull() && !accessObject.IsUnknown() {
		access, d := gen.NewAccessValue(gen.AccessValue{}.AttributeTypes(ctx), accessObject.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if access.Action.ValueString() == "block" {
			diags.AddAttributeError(at, "Content scanning on a block rule",
				"tracking.data_snippet and tracking.evidence_storage record the content a rule "+
					"matched, but access.action = \"block\" stops the request before there is any.")
		}
	}
	if dlpProfileMissing {
		diags.AddAttributeError(at, "Content scanning without a data profile",
			"tracking.data_snippet and tracking.evidence_storage record the content a rule "+
				"matched, so they need data_controls.dlp_profile_id to say what to look for.")
	}
}

// --- pre-login ----------------------------------------------------------------

// A pre-login rule applies to anonymous users: no identity to scope by, no session to log.
func validatePrelogin(
	ctx context.Context,
	authenticationState basetypes.StringValue,
	mode basetypes.StringValue,
	scopeObject basetypes.ObjectValue,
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
	if !scopeObject.IsNull() && !scopeObject.IsUnknown() {
		scope, d := gen.NewScopeValue(gen.ScopeValue{}.AttributeTypes(ctx), scopeObject.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}

		if !scope.Users.IsNull() && !scope.Users.IsUnknown() {
			users, d := gen.NewUsersValue(gen.UsersValue{}.AttributeTypes(ctx), scope.Users.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !users.Users.IsNull() && (users.Users.IsUnknown() || len(users.Users.Elements()) > 0) {
				scopeHasConditions = true
			}
			if !users.UserGroups.IsNull() && (users.UserGroups.IsUnknown() || len(users.UserGroups.Elements()) > 0) {
				scopeHasConditions = true
			}
		}

		if !scope.DeviceGroups.IsNull() && !scope.DeviceGroups.IsUnknown() {
			deviceGroups, d := gen.NewDeviceGroupsValue(gen.DeviceGroupsValue{}.AttributeTypes(ctx), scope.DeviceGroups.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !deviceGroups.DeviceGroups.IsNull() && (deviceGroups.DeviceGroups.IsUnknown() || len(deviceGroups.DeviceGroups.Elements()) > 0) {
				scopeHasConditions = true
			}
		}

		if !scope.Locations.IsNull() && !scope.Locations.IsUnknown() {
			locations, d := gen.NewLocationsValue(gen.LocationsValue{}.AttributeTypes(ctx), scope.Locations.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !locations.Locations.IsNull() && (locations.Locations.IsUnknown() || len(locations.Locations.Elements()) > 0) {
				scopeHasConditions = true
			}
		}

		if !scope.PrivateIps.IsNull() && !scope.PrivateIps.IsUnknown() {
			privateIps, d := gen.NewPrivateIpsValue(gen.PrivateIpsValue{}.AttributeTypes(ctx), scope.PrivateIps.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !privateIps.PrivateIps.IsNull() && (privateIps.PrivateIps.IsUnknown() || len(privateIps.PrivateIps.Elements()) > 0) {
				scopeHasConditions = true
			}
		}

		if !scope.PublicIps.IsNull() && !scope.PublicIps.IsUnknown() {
			publicIps, d := gen.NewPublicIpsValue(gen.PublicIpsValue{}.AttributeTypes(ctx), scope.PublicIps.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !publicIps.PublicIps.IsNull() && (publicIps.PublicIps.IsUnknown() || len(publicIps.PublicIps.Elements()) > 0) {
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

	validatePreloginApplications(ctx, applications, diags)
	validatePreloginAccess(ctx, access, diags)

	if !loginControls.IsNull() {
		diags.AddAttributeError(path.Root("login_controls"), "Login controls on a pre-login rule",
			"login_controls govern how a user signs in, so they cannot apply when "+
				"authentication_state = \"unauthenticated\".")
	}
	if !dataControls.IsNull() {
		diags.AddAttributeError(path.Root("data_controls"), "Data controls on a pre-login rule",
			"data_controls are not allowed when authentication_state = \"unauthenticated\".")
	}

	validatePreloginTracking(ctx, tracking, diags)
}

func validatePreloginApplications(ctx context.Context, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applicationsObject.IsNull() || applicationsObject.IsUnknown() {
		return
	}
	applications, d := gen.NewApplicationsValue(gen.ApplicationsValue{}.AttributeTypes(ctx), applicationsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("applications")

	if !applications.Private.IsNull() && !applications.Private.IsUnknown() {
		private, d := gen.NewPrivateValue(gen.PrivateValue{}.AttributeTypes(ctx), applications.Private.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		privateMode := private.AccessMode
		if !privateMode.IsNull() && !privateMode.IsUnknown() && privateMode.ValueString() != "none" {
			diags.AddAttributeError(at.AtName("private"), "Non-SaaS application on a pre-login rule",
				"only saas and application_groups can be configured when authentication_state = "+
					"\"unauthenticated\". Set applications.private.access_mode = \"none\".")
		}
	}

	if !applications.NonWeb.IsNull() && !applications.NonWeb.IsUnknown() {
		nonWeb, d := gen.NewNonWebValue(gen.NonWebValue{}.AttributeTypes(ctx), applications.NonWeb.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		nonWebMode := nonWeb.AccessMode
		nonWebModeActive := !nonWebMode.IsNull() && !nonWebMode.IsUnknown() && nonWebMode.ValueString() != "none"
		if nonWebModeActive || nonWeb.AllowManualConnection.ValueBool() {
			diags.AddAttributeError(at.AtName("non_web"), "Non-SaaS application on a pre-login rule",
				"only saas and application_groups can be configured when authentication_state = "+
					"\"unauthenticated\". Set applications.non_web.access_mode = \"none\".")
		}
	}

	if !applications.LocalDesktop.IsNull() && !applications.LocalDesktop.IsUnknown() {
		localDesktop, d := gen.NewLocalDesktopValue(gen.LocalDesktopValue{}.AttributeTypes(ctx), applications.LocalDesktop.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		localDesktopMode := localDesktop.AccessMode
		if !localDesktopMode.IsNull() && !localDesktopMode.IsUnknown() && localDesktopMode.ValueString() != "none" {
			diags.AddAttributeError(at.AtName("local_desktop"), "Non-SaaS application on a pre-login rule",
				"only saas and application_groups can be configured when authentication_state = "+
					"\"unauthenticated\". Set applications.local_desktop.access_mode = \"none\".")
		}
	}

	if !applications.TenantConditions.IsNull() && !applications.TenantConditions.IsUnknown() {
		diags.AddAttributeError(at.AtName("tenant_conditions"), "Tenant conditions on a pre-login rule",
			"tenant_conditions match a signed-in account's tenant, which an anonymous user "+
				"does not have.")
	}

	// A pre-login rule still has to say what it applies to.
	saasActive := false
	if !applications.Saas.IsNull() && !applications.Saas.IsUnknown() {
		saas, d := gen.NewSaasValue(gen.SaasValue{}.AttributeTypes(ctx), applications.Saas.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}

		if !saas.Specific____.IsNull() && !saas.Specific____.IsUnknown() {
			saasSpecific, d := gen.NewSpecific____Value(gen.Specific____Value{}.AttributeTypes(ctx), saas.Specific____.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !saasSpecific.WebClassifications.IsNull() && !saasSpecific.WebClassifications.IsUnknown() {
				diags.AddAttributeError(at.AtName("saas").AtName("specific").AtName("web_classifications"),
					"Web classifications on a pre-login rule",
					"web_classifications are not allowed when authentication_state = \"unauthenticated\".")
			}
		}

		saasMode := saas.AccessMode
		if saasMode.IsNull() || saasMode.IsUnknown() || saasMode.ValueString() != "none" {
			saasActive = true
		}
	}
	groupsActive := false
	if !applications.ApplicationGroups.IsNull() && !applications.ApplicationGroups.IsUnknown() {
		applicationGroups, d := gen.NewApplicationGroupsValue(gen.ApplicationGroupsValue{}.AttributeTypes(ctx), applications.ApplicationGroups.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		groupsMode := applicationGroups.AccessMode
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
func validatePreloginAccess(ctx context.Context, accessObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if accessObject.IsNull() || accessObject.IsUnknown() {
		return
	}
	access, d := gen.NewAccessValue(gen.AccessValue{}.AttributeTypes(ctx), accessObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("access")
	action := access.Action

	if !action.IsNull() && !action.IsUnknown() && action.ValueString() != "allow" && action.ValueString() != "block" {
		diags.AddAttributeError(at.AtName("action"), "Unsupported action on a pre-login rule",
			"access.action must be \"allow\" or \"block\" when authentication_state = "+
				"\"unauthenticated\"; "+strconv.Quote(action.ValueString())+" is not allowed.")
	}

	if !access.AddressBarLabel.IsNull() && !access.AddressBarLabel.IsUnknown() {
		diags.AddAttributeError(at.AtName("address_bar_label"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.address_bar_label.")
	}
	if !access.AuthenticationDurationMinutes.IsNull() && !access.AuthenticationDurationMinutes.IsUnknown() {
		diags.AddAttributeError(at.AtName("authentication_duration_minutes"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.authentication_duration_minutes.")
	}
	if !access.CustomDialogText.IsNull() && !access.CustomDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.custom_dialog_text.")
	}
	if !access.CustomLabel.IsNull() && !access.CustomLabel.IsUnknown() {
		diags.AddAttributeError(at.AtName("custom_label"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.custom_label.")
	}
	if !access.EnforceRedirect.IsNull() && !access.EnforceRedirect.IsUnknown() {
		diags.AddAttributeError(at.AtName("enforce_redirect"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.enforce_redirect.")
	}
	if !access.EnforceRedirectDialogText.IsNull() && !access.EnforceRedirectDialogText.IsUnknown() {
		diags.AddAttributeError(at.AtName("enforce_redirect_dialog_text"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.enforce_redirect_dialog_text.")
	}
	// false is the schema default, so only true is a violation.
	if access.MfaRequired.ValueBool() {
		diags.AddAttributeError(at.AtName("mfa_required"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.mfa_required.")
	}
	if !access.OpenInPrismaBrowser.IsNull() && !access.OpenInPrismaBrowser.IsUnknown() {
		diags.AddAttributeError(at.AtName("open_in_prisma_browser"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.open_in_prisma_browser.")
	}
	if !access.UserPrompt.IsNull() && !access.UserPrompt.IsUnknown() {
		diags.AddAttributeError(at.AtName("user_prompt"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.user_prompt.")
	}
	if !access.WebpageFrame.IsNull() && !access.WebpageFrame.IsUnknown() {
		diags.AddAttributeError(at.AtName("webpage_frame"), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access.webpage_frame.")
	}
}

// GET reports log_level "off" and false booleans for a pre-login rule, so those have to round-trip.
func validatePreloginTracking(ctx context.Context, trackingObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if trackingObject.IsNull() || trackingObject.IsUnknown() {
		return
	}
	tracking, d := gen.NewTrackingValue(gen.TrackingValue{}.AttributeTypes(ctx), trackingObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("tracking")

	if !tracking.LogLevel.IsNull() && !tracking.LogLevel.IsUnknown() && tracking.LogLevel.ValueString() != "off" {
		diags.AddAttributeError(at.AtName("log_level"), "Logging on a pre-login rule",
			"tracking.log_level must be \"off\" when authentication_state = \"unauthenticated\": "+
				"there is no signed-in user to attribute activity to.")
	}
	if tracking.SessionRecording.ValueBool() {
		diags.AddAttributeError(at.AtName("session_recording"), "Session recording on a pre-login rule",
			"tracking.session_recording must be false when authentication_state = \"unauthenticated\".")
	}
	if !tracking.DataSnippet.IsNull() && !tracking.DataSnippet.IsUnknown() {
		diags.AddAttributeError(at.AtName("data_snippet"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.data_snippet.")
	}
	if !tracking.EvidenceStorage.IsNull() && !tracking.EvidenceStorage.IsUnknown() {
		diags.AddAttributeError(at.AtName("evidence_storage"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.evidence_storage.")
	}
	if !tracking.EvidenceType.IsNull() && !tracking.EvidenceType.IsUnknown() {
		diags.AddAttributeError(at.AtName("evidence_type"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.evidence_type.")
	}
	if !tracking.ShouldLogGenAiPrompt.IsNull() && !tracking.ShouldLogGenAiPrompt.IsUnknown() {
		diags.AddAttributeError(at.AtName("should_log_gen_ai_prompt"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.should_log_gen_ai_prompt.")
	}
	if !tracking.ShouldLogQueryParams.IsNull() && !tracking.ShouldLogQueryParams.IsUnknown() {
		diags.AddAttributeError(at.AtName("should_log_query_params"), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking.should_log_query_params.")
	}
}

// --- login controls -------------------------------------------------------------

// A login prompt cannot hold a "0" window, unlike a data control prompt.
func validateFormLogin(ctx context.Context, loginControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControlsObject.IsNull() || loginControlsObject.IsUnknown() {
		return
	}
	loginControls, d := gen.NewLoginControlsValue(gen.LoginControlsValue{}.AttributeTypes(ctx), loginControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if loginControls.FormLogin.IsNull() || loginControls.FormLogin.IsUnknown() {
		return
	}
	control, d := gen.NewFormLoginValue(gen.FormLoginValue{}.AttributeTypes(ctx), loginControls.FormLogin.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("login_controls").AtName("form_login")
	action := control.Action
	domains := control.Domains
	customDialogText := control.CustomDialogText____________
	userPrompt := control.UserPrompt_________
	mfaRequired := control.MfaRequired
	accountProtection := control.AccountProtection
	sharedAccountProtection := control.SharedAccountProtection

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		prompt, d := gen.NewUserPrompt_________Value(gen.UserPrompt_________Value{}.AttributeTypes(ctx), userPrompt.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !prompt.DurationMinutes.IsNull() && !prompt.DurationMinutes.IsUnknown() {
			if prompt.Mode.ValueString() == "none" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"login_controls.form_login.user_prompt sets duration_minutes while mode = \"none\", "+
						"which shows no prompt, so there is no window to keep.")
			}
			if prompt.DurationMinutes.ValueString() == "0" {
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

func validateIdpLogin(ctx context.Context, loginControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControlsObject.IsNull() || loginControlsObject.IsUnknown() {
		return
	}
	loginControls, d := gen.NewLoginControlsValue(gen.LoginControlsValue{}.AttributeTypes(ctx), loginControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if loginControls.IdpLogin.IsNull() || loginControls.IdpLogin.IsUnknown() {
		return
	}
	control, d := gen.NewIdpLoginValue(gen.IdpLoginValue{}.AttributeTypes(ctx), loginControls.IdpLogin.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("login_controls").AtName("idp_login")
	action := control.Action
	providerList := control.Providers
	customDialogText := control.CustomDialogText_____________
	userPrompt := control.UserPrompt__________

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		prompt, d := gen.NewUserPrompt__________Value(gen.UserPrompt__________Value{}.AttributeTypes(ctx), userPrompt.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !prompt.DurationMinutes.IsNull() && !prompt.DurationMinutes.IsUnknown() {
			if prompt.Mode.ValueString() == "none" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"login_controls.idp_login.user_prompt sets duration_minutes while mode = \"none\", "+
						"which shows no prompt, so there is no window to keep.")
			}
			if prompt.DurationMinutes.ValueString() == "0" {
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
			provider, ok := element.(basetypes.StringValue)
			if !ok {
				diags.AddAttributeError(at.AtName("providers"), "Unexpected value type",
					"login_controls.idp_login.providers holds a value that is not a string. "+
						"This is always an issue with the provider and should be reported to the provider developers.")
				return
			}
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

func validateSocialLogin(ctx context.Context, loginControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControlsObject.IsNull() || loginControlsObject.IsUnknown() {
		return
	}
	loginControls, d := gen.NewLoginControlsValue(gen.LoginControlsValue{}.AttributeTypes(ctx), loginControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if loginControls.SocialLogin.IsNull() || loginControls.SocialLogin.IsUnknown() {
		return
	}
	control, d := gen.NewSocialLoginValue(gen.SocialLoginValue{}.AttributeTypes(ctx), loginControls.SocialLogin.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("login_controls").AtName("social_login")
	action := control.Action
	providerList := control.Providers
	googleDomainList := control.GoogleAllowedDomains
	customDialogText := control.CustomDialogText_______________
	userPrompt := control.UserPrompt____________
	mfaRequired := control.MfaRequired

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		prompt, d := gen.NewUserPrompt____________Value(gen.UserPrompt____________Value{}.AttributeTypes(ctx), userPrompt.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !prompt.DurationMinutes.IsNull() && !prompt.DurationMinutes.IsUnknown() {
			if prompt.Mode.ValueString() == "none" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"login_controls.social_login.user_prompt sets duration_minutes while mode = \"none\", "+
						"which shows no prompt, so there is no window to keep.")
			}
			if prompt.DurationMinutes.ValueString() == "0" {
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
			provider, ok := element.(basetypes.StringValue)
			if !ok {
				diags.AddAttributeError(at.AtName("providers"), "Unexpected value type",
					"login_controls.social_login.providers holds a value that is not a string. "+
						"This is always an issue with the provider and should be reported to the provider developers.")
				return
			}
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
			domain, ok := element.(basetypes.StringValue)
			if !ok {
				diags.AddAttributeError(at.AtName("google_allowed_domains"), "Unexpected value type",
					"login_controls.social_login.google_allowed_domains holds a value that is not a string. "+
						"This is always an issue with the provider and should be reported to the provider developers.")
				return
			}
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

func validatePasskeyLogin(ctx context.Context, loginControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if loginControlsObject.IsNull() || loginControlsObject.IsUnknown() {
		return
	}
	loginControls, d := gen.NewLoginControlsValue(gen.LoginControlsValue{}.AttributeTypes(ctx), loginControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if loginControls.PasskeyLogin.IsNull() || loginControls.PasskeyLogin.IsUnknown() {
		return
	}
	control, d := gen.NewPasskeyLoginValue(gen.PasskeyLoginValue{}.AttributeTypes(ctx), loginControls.PasskeyLogin.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("login_controls").AtName("passkey_login")
	action := control.Action
	customDialogText := control.CustomDialogText______________
	userPrompt := control.UserPrompt___________
	mfaRequired := control.MfaRequired

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		prompt, d := gen.NewUserPrompt___________Value(gen.UserPrompt___________Value{}.AttributeTypes(ctx), userPrompt.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !prompt.DurationMinutes.IsNull() && !prompt.DurationMinutes.IsUnknown() {
			if prompt.Mode.ValueString() == "none" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"login_controls.passkey_login.user_prompt sets duration_minutes while mode = \"none\", "+
						"which shows no prompt, so there is no window to keep.")
			}
			if prompt.DurationMinutes.ValueString() == "0" {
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
func validateClipboard(ctx context.Context, dataControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControlsObject.IsNull() || dataControlsObject.IsUnknown() {
		return
	}
	dataControls, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if dataControls.Clipboard.IsNull() || dataControls.Clipboard.IsUnknown() {
		return
	}
	clipboard, d := gen.NewClipboardValue(gen.ClipboardValue{}.AttributeTypes(ctx), dataControls.Clipboard.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("data_controls").AtName("clipboard")

	anyActive := false
	allKnown := true

	if !clipboard.DataOut.IsNull() && !clipboard.DataOut.IsUnknown() {
		validateClipboardDataOut(ctx, clipboard.DataOut, diags)
		dataOut, d := gen.NewDataOutValue(gen.DataOutValue{}.AttributeTypes(ctx), clipboard.DataOut.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if dataOut.Active.IsUnknown() {
			allKnown = false
		}
		if dataOut.Active.ValueBool() {
			anyActive = true
		}
	}

	if !clipboard.DataIn.IsNull() && !clipboard.DataIn.IsUnknown() {
		validateClipboardDataIn(ctx, clipboard.DataIn, diags)
		dataIn, d := gen.NewDataInValue(gen.DataInValue{}.AttributeTypes(ctx), clipboard.DataIn.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if dataIn.Active.IsUnknown() {
			allKnown = false
		}
		if dataIn.Active.ValueBool() {
			anyActive = true
		}
	}

	if !anyActive && allKnown {
		diags.AddAttributeError(at, "Clipboard control does nothing",
			"data_controls.clipboard sets active = false in both directions, so it governs "+
				"nothing. Set data_in.active or data_out.active to true, or remove the control.")
	}
}

func validateClipboardDataOut(ctx context.Context, dataOutObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	dataOut, d := gen.NewDataOutValue(gen.DataOutValue{}.AttributeTypes(ctx), dataOutObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("data_controls").AtName("clipboard").AtName("data_out")
	active := dataOut.Active
	action := dataOut.Action
	excludeOmnibox := dataOut.ExcludeOmnibox
	userPrompt := dataOut.UserPrompt__
	customDialogText := dataOut.CustomDialogText___

	if active.IsNull() || (!active.IsUnknown() && !active.ValueBool()) {
		if !action.IsNull() && !action.IsUnknown() {
			diags.AddAttributeError(at.AtName("action"), "Unused clipboard setting",
				"data_controls.clipboard.data_out.action has no effect while active = false.")
		}
		if !excludeOmnibox.IsNull() && !excludeOmnibox.IsUnknown() {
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

	if action.ValueString() != "block" && !excludeOmnibox.IsNull() && !excludeOmnibox.IsUnknown() {
		diags.AddAttributeError(at.AtName("exclude_omnibox"), "Unused clipboard exclusion",
			"data_controls.clipboard.data_out.exclude_omnibox exempts the address bar from a block, so it "+
				"applies only when action = \"block\".")
	}

	if userPrompt.IsNull() || userPrompt.IsUnknown() {
		return
	}
	prompt, d := gen.NewUserPrompt__Value(gen.UserPrompt__Value{}.AttributeTypes(ctx), userPrompt.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	promptMode := prompt.Mode
	promptDuration := prompt.DurationMinutes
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

func validateClipboardDataIn(ctx context.Context, dataInObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	dataIn, d := gen.NewDataInValue(gen.DataInValue{}.AttributeTypes(ctx), dataInObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("data_controls").AtName("clipboard").AtName("data_in")
	active := dataIn.Active
	action := dataIn.Action
	excludeOmnibox := dataIn.ExcludeOmnibox
	userPrompt := dataIn.UserPrompt_
	customDialogText := dataIn.CustomDialogText__

	if active.IsNull() || (!active.IsUnknown() && !active.ValueBool()) {
		if !action.IsNull() && !action.IsUnknown() {
			diags.AddAttributeError(at.AtName("action"), "Unused clipboard setting",
				"data_controls.clipboard.data_in.action has no effect while active = false.")
		}
		if !excludeOmnibox.IsNull() && !excludeOmnibox.IsUnknown() {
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

	if action.ValueString() != "block" && !excludeOmnibox.IsNull() && !excludeOmnibox.IsUnknown() {
		diags.AddAttributeError(at.AtName("exclude_omnibox"), "Unused clipboard exclusion",
			"data_controls.clipboard.data_in.exclude_omnibox exempts the address bar from a block, so it "+
				"applies only when action = \"block\".")
	}

	if userPrompt.IsNull() || userPrompt.IsUnknown() {
		return
	}
	prompt, d := gen.NewUserPrompt_Value(gen.UserPrompt_Value{}.AttributeTypes(ctx), userPrompt.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	promptMode := prompt.Mode
	promptDuration := prompt.DurationMinutes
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

func validateMaliciousFileProtection(ctx context.Context, dataControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControlsObject.IsNull() || dataControlsObject.IsUnknown() {
		return
	}
	dataControls, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if dataControls.MaliciousFileProtection.IsNull() || dataControls.MaliciousFileProtection.IsUnknown() {
		return
	}
	control, d := gen.NewMaliciousFileProtectionValue(gen.MaliciousFileProtectionValue{}.AttributeTypes(ctx), dataControls.MaliciousFileProtection.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("data_controls").AtName("malicious_file_protection")
	action := control.Action
	detectionAction := control.DetectionAction
	provider := control.Provider
	scanConfigurationId := control.ScanConfigurationId
	scanDownloads := control.ScanDownloads
	scanUploads := control.ScanUploads
	blockOnScanError := control.BlockOnScanError
	blockOversizedFiles := control.BlockOversizedFiles
	blockUnsupportedFileTypes := control.BlockUnsupportedFileTypes
	customDialogText := control.CustomDialogText________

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
		if !scanDownloads.IsNull() && !scanDownloads.IsUnknown() {
			diags.AddAttributeError(at.AtName("scan_downloads"), "Unused control setting",
				"data_controls.malicious_file_protection.scan_downloads has no effect while action = \"disable\".")
		}
		if !scanUploads.IsNull() && !scanUploads.IsUnknown() {
			diags.AddAttributeError(at.AtName("scan_uploads"), "Unused control setting",
				"data_controls.malicious_file_protection.scan_uploads has no effect while action = \"disable\".")
		}
		if !blockOnScanError.IsNull() && !blockOnScanError.IsUnknown() {
			diags.AddAttributeError(at.AtName("block_on_scan_error"), "Unused control setting",
				"data_controls.malicious_file_protection.block_on_scan_error has no effect while action = \"disable\".")
		}
		if !blockOversizedFiles.IsNull() && !blockOversizedFiles.IsUnknown() {
			diags.AddAttributeError(at.AtName("block_oversized_files"), "Unused control setting",
				"data_controls.malicious_file_protection.block_oversized_files has no effect while action = \"disable\".")
		}
		if !blockUnsupportedFileTypes.IsNull() && !blockUnsupportedFileTypes.IsUnknown() {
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
		if !blockOnScanError.IsNull() && !blockOnScanError.IsUnknown() {
			diags.AddAttributeError(at.AtName("block_on_scan_error"), "Blocking under detect-only",
				"data_controls.malicious_file_protection.block_on_scan_error blocks a file, but "+
					"detection_action = \"detectOnly\" only reports.")
		}
		if !blockOversizedFiles.IsNull() && !blockOversizedFiles.IsUnknown() {
			diags.AddAttributeError(at.AtName("block_oversized_files"), "Blocking under detect-only",
				"data_controls.malicious_file_protection.block_oversized_files blocks a file, but "+
					"detection_action = \"detectOnly\" only reports.")
		}
		if !blockUnsupportedFileTypes.IsNull() && !blockUnsupportedFileTypes.IsUnknown() {
			diags.AddAttributeError(at.AtName("block_unsupported_file_types"), "Blocking under detect-only",
				"data_controls.malicious_file_protection.block_unsupported_file_types blocks a file, but "+
					"detection_action = \"detectOnly\" only reports.")
		}
	}
}

// Unlike a login prompt, "0" is a legal window here.
func validateScreenshot(ctx context.Context, dataControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControlsObject.IsNull() || dataControlsObject.IsUnknown() {
		return
	}
	dataControls, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if dataControls.Screenshot.IsNull() || dataControls.Screenshot.IsUnknown() {
		return
	}
	control, d := gen.NewScreenshotValue(gen.ScreenshotValue{}.AttributeTypes(ctx), dataControls.Screenshot.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("data_controls").AtName("screenshot")
	action := control.Action
	userPrompt := control.UserPrompt______
	allowBrowserSnippingTool := control.AllowBrowserSnippingTool
	allowSpecificScreenShareApps := control.AllowSpecificScreenShareApps
	allowedApplicationIds := control.AllowedApplicationIds

	actionKnown := !action.IsNull() && !action.IsUnknown()

	if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
		if actionKnown && action.ValueString() != "allow" {
			diags.AddAttributeError(at.AtName("user_prompt"), "Unused prompt",
				"data_controls.screenshot.user_prompt applies only when action = \"allow\", but it is "+
					strconv.Quote(action.ValueString())+".")
		}
		prompt, d := gen.NewUserPrompt______Value(gen.UserPrompt______Value{}.AttributeTypes(ctx), userPrompt.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !prompt.DurationMinutes.IsNull() && !prompt.DurationMinutes.IsUnknown() &&
			!prompt.Mode.IsNull() && !prompt.Mode.IsUnknown() && prompt.Mode.ValueString() != "adminApproval" {
			diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
				"Unused prompt duration",
				"data_controls.screenshot.user_prompt.duration_minutes is the window an approval "+
					"lasts, so it applies only when mode = \"adminApproval\"; it is "+
					strconv.Quote(prompt.Mode.ValueString())+".")
		}
	}

	if !actionKnown {
		return
	}

	if action.ValueString() != "allowSpecific" {
		if !allowBrowserSnippingTool.IsNull() && !allowBrowserSnippingTool.IsUnknown() {
			diags.AddAttributeError(at.AtName("allow_browser_snipping_tool"), "Unused screenshot exception",
				"data_controls.screenshot.allow_browser_snipping_tool carves out an exception, so it applies only "+
					"when action = \"allowSpecific\"; it is "+strconv.Quote(action.ValueString())+".")
		}
		if !allowSpecificScreenShareApps.IsNull() && !allowSpecificScreenShareApps.IsUnknown() {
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

func validateWatermarking(ctx context.Context, dataControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControlsObject.IsNull() || dataControlsObject.IsUnknown() {
		return
	}
	dataControls, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if dataControls.WebpageWatermarking.IsNull() || dataControls.WebpageWatermarking.IsUnknown() {
		return
	}
	control, d := gen.NewWebpageWatermarkingValue(gen.WebpageWatermarkingValue{}.AttributeTypes(ctx), dataControls.WebpageWatermarking.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("data_controls").AtName("webpage_watermarking")

	if control.Action.ValueString() == "disable" && !control.Settings.IsNull() && !control.Settings.IsUnknown() {
		diags.AddAttributeError(at.AtName("settings"), "Unused watermark settings",
			"data_controls.webpage_watermarking.settings style a watermark that action = "+
				"\"disable\" does not draw.")
	}

	if control.Settings.IsNull() || control.Settings.IsUnknown() {
		return
	}
	settings, d := gen.NewSettingsValue(gen.SettingsValue{}.AttributeTypes(ctx), control.Settings.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	logo := settings.ShowCompanyLogo
	text := settings.ShowTextDetails
	qr := settings.ShowQrCode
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

func validateDataMasking(ctx context.Context, dataControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControlsObject.IsNull() || dataControlsObject.IsUnknown() {
		return
	}
	dataControls, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if dataControls.WebpageDataMasking.IsNull() || dataControls.WebpageDataMasking.IsUnknown() {
		return
	}
	control, d := gen.NewWebpageDataMaskingValue(gen.WebpageDataMaskingValue{}.AttributeTypes(ctx), dataControls.WebpageDataMasking.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("data_controls").AtName("webpage_data_masking")
	action := control.Action
	maskType := control.MaskType
	visibleCharacterCount := control.VisibleCharacterCount
	userPrompt := control.UserPrompt________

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
		prompt, d := gen.NewUserPrompt________Value(gen.UserPrompt________Value{}.AttributeTypes(ctx), userPrompt.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !prompt.DurationMinutes.IsNull() && !prompt.DurationMinutes.IsUnknown() &&
			!prompt.Mode.IsNull() && !prompt.Mode.IsUnknown() && prompt.Mode.ValueString() != "adminApproval" {
			diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
				"Unused prompt duration",
				"data_controls.webpage_data_masking.user_prompt.duration_minutes is the window an approval "+
					"lasts, so it applies only when mode = \"adminApproval\"; it is "+
					strconv.Quote(prompt.Mode.ValueString())+".")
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

func validateSimpleControls(ctx context.Context, dataControlsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if dataControlsObject.IsNull() || dataControlsObject.IsUnknown() {
		return
	}
	dataControls, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	if !dataControls.TypingGuard.IsNull() && !dataControls.TypingGuard.IsUnknown() {
		typingGuard, d := gen.NewTypingGuardValue(gen.TypingGuardValue{}.AttributeTypes(ctx), dataControls.TypingGuard.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		at := path.Root("data_controls").AtName("typing_guard")
		action := typingGuard.Action
		userPrompt := typingGuard.UserPrompt_______
		customDialogText := typingGuard.CustomDialogText___________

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
			prompt, d := gen.NewUserPrompt_______Value(gen.UserPrompt_______Value{}.AttributeTypes(ctx), userPrompt.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !prompt.DurationMinutes.IsNull() && !prompt.DurationMinutes.IsUnknown() &&
				!prompt.Mode.IsNull() && !prompt.Mode.IsUnknown() && prompt.Mode.ValueString() != "adminApproval" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"data_controls.typing_guard.user_prompt.duration_minutes is the window an approval "+
						"lasts, so it applies only when mode = \"adminApproval\"; it is "+
						strconv.Quote(prompt.Mode.ValueString())+".")
			}
		}
	}

	if !dataControls.ReadOnlyWebpage.IsNull() && !dataControls.ReadOnlyWebpage.IsUnknown() {
		readOnlyWebpage, d := gen.NewReadOnlyWebpageValue(gen.ReadOnlyWebpageValue{}.AttributeTypes(ctx), dataControls.ReadOnlyWebpage.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		at := path.Root("data_controls").AtName("read_only_webpage")
		action := readOnlyWebpage.Action
		customDialogText := readOnlyWebpage.CustomDialogText__________

		if action.ValueString() == "disable" && !readOnlyWebpage.AllowLoginForms.IsNull() && !readOnlyWebpage.AllowLoginForms.IsUnknown() {
			diags.AddAttributeError(at.AtName("allow_login_forms"), "Unused control setting",
				"data_controls.read_only_webpage.allow_login_forms has no effect while action = \"disable\".")
		}
		if action.ValueString() == "disable" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused control setting",
				"data_controls.read_only_webpage.custom_dialog_text has no effect while action = \"disable\".")
		}
	}

	if !dataControls.LivePageScanning.IsNull() && !dataControls.LivePageScanning.IsUnknown() {
		livePageScanning, d := gen.NewLivePageScanningValue(gen.LivePageScanningValue{}.AttributeTypes(ctx), dataControls.LivePageScanning.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		at := path.Root("data_controls").AtName("live_page_scanning")
		customDialogText := livePageScanning.CustomDialogText_______

		if livePageScanning.Action.ValueString() == "disable" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused control setting",
				"data_controls.live_page_scanning.custom_dialog_text has no effect while action = \"disable\".")
		}
	}

	if !dataControls.Print.IsNull() && !dataControls.Print.IsUnknown() {
		printControl, d := gen.NewPrintValue(gen.PrintValue{}.AttributeTypes(ctx), dataControls.Print.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		at := path.Root("data_controls").AtName("print")
		action := printControl.Action
		userPrompt := printControl.UserPrompt_____

		if !userPrompt.IsNull() && !userPrompt.IsUnknown() {
			if !action.IsNull() && !action.IsUnknown() && action.ValueString() != "allow" {
				diags.AddAttributeError(at.AtName("user_prompt"), "Unused prompt",
					"data_controls.print.user_prompt applies only when action = \"allow\", but it is "+
						strconv.Quote(action.ValueString())+".")
			}
			prompt, d := gen.NewUserPrompt_____Value(gen.UserPrompt_____Value{}.AttributeTypes(ctx), userPrompt.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !prompt.DurationMinutes.IsNull() && !prompt.DurationMinutes.IsUnknown() &&
				!prompt.Mode.IsNull() && !prompt.Mode.IsUnknown() && prompt.Mode.ValueString() != "adminApproval" {
				diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
					"Unused prompt duration",
					"data_controls.print.user_prompt.duration_minutes is the window an approval "+
						"lasts, so it applies only when mode = \"adminApproval\"; it is "+
						strconv.Quote(prompt.Mode.ValueString())+".")
			}
		}
	}

	// A dialog explains a block, so an allow has nothing to explain.
	if !dataControls.GenAiprompt.IsNull() && !dataControls.GenAiprompt.IsUnknown() {
		genAiPrompt, d := gen.NewGenAipromptValue(gen.GenAipromptValue{}.AttributeTypes(ctx), dataControls.GenAiprompt.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		customDialogText := genAiPrompt.CustomDialogText______
		if genAiPrompt.Action.ValueString() == "allow" && !customDialogText.IsNull() && !customDialogText.IsUnknown() {
			diags.AddAttributeError(path.Root("data_controls").AtName("gen_aiprompt").AtName("custom_dialog_text"),
				"Unused dialog text",
				"data_controls.gen_aiprompt.custom_dialog_text explains a block, but action = \"allow\".")
		}
	}

	// selectors name the page elements to remove, so enable needs them and disable ignores them.
	if !dataControls.WebUserInteraction.IsNull() && !dataControls.WebUserInteraction.IsUnknown() {
		webUserInteraction, d := gen.NewWebUserInteractionValue(gen.WebUserInteractionValue{}.AttributeTypes(ctx), dataControls.WebUserInteraction.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		at := path.Root("data_controls").AtName("web_user_interaction")
		action := webUserInteraction.Action
		selectors := webUserInteraction.Selectors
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
func validateFileDownload(ctx context.Context, fileProtectionObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if fileProtectionObject.IsNull() || fileProtectionObject.IsUnknown() {
		return
	}
	fileProtection, d := gen.NewFileProtectionValue(gen.FileProtectionValue{}.AttributeTypes(ctx), fileProtectionObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if fileProtection.FileDownload.IsNull() || fileProtection.FileDownload.IsUnknown() {
		return
	}
	fileDownload, d := gen.NewFileDownloadValue(gen.FileDownloadValue{}.AttributeTypes(ctx), fileProtection.FileDownload.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("data_controls").AtName("file_protection").AtName("file_download")
	action := fileDownload.Action
	cloudStorageProvider := fileDownload.CloudStorageProvider
	beforeDownloadObject := fileDownload.BeforeDownload
	customDialogText := fileDownload.CustomDialogText____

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
	if !beforeDownloadObject.IsNull() && !beforeDownloadObject.IsUnknown() {
		beforeDownload, d := gen.NewBeforeDownloadValue(gen.BeforeDownloadValue{}.AttributeTypes(ctx), beforeDownloadObject.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !beforeDownload.UserPrompt___.IsNull() && !beforeDownload.UserPrompt___.IsUnknown() {
			prompt, d := gen.NewUserPrompt___Value(gen.UserPrompt___Value{}.AttributeTypes(ctx), beforeDownload.UserPrompt___.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			promptAt := at.AtName("before_download").AtName("user_prompt")
			promptMode := prompt.Mode
			promptDuration := prompt.DurationMinutes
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

func validateFileUpload(ctx context.Context, fileProtectionObject basetypes.ObjectValue, diags *diag.Diagnostics) {
	if fileProtectionObject.IsNull() || fileProtectionObject.IsUnknown() {
		return
	}
	fileProtection, d := gen.NewFileProtectionValue(gen.FileProtectionValue{}.AttributeTypes(ctx), fileProtectionObject.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if fileProtection.FileUpload.IsNull() || fileProtection.FileUpload.IsUnknown() {
		return
	}
	fileUpload, d := gen.NewFileUploadValue(gen.FileUploadValue{}.AttributeTypes(ctx), fileProtection.FileUpload.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	at := path.Root("data_controls").AtName("file_protection").AtName("file_upload")
	action := fileUpload.Action
	beforeUploadObject := fileUpload.BeforeUpload
	customDialogText := fileUpload.CustomDialogText_____

	promptActive := false
	if !beforeUploadObject.IsNull() && !beforeUploadObject.IsUnknown() {
		beforeUpload, d := gen.NewBeforeUploadValue(gen.BeforeUploadValue{}.AttributeTypes(ctx), beforeUploadObject.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !beforeUpload.UserPrompt____.IsNull() && !beforeUpload.UserPrompt____.IsUnknown() {
			prompt, d := gen.NewUserPrompt____Value(gen.UserPrompt____Value{}.AttributeTypes(ctx), beforeUpload.UserPrompt____.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			promptAt := at.AtName("before_upload").AtName("user_prompt")
			promptMode := prompt.Mode
			promptDuration := prompt.DurationMinutes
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
