// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// Runs offline, before Configure, so nothing here may call the API.
//
// AtLeastOneOf reports whenever every listed path is null and has no concept of
// an absent parent, so it is safe only under a Required one. applications is
// the only such parent here; the rest are guarded in ValidateConfig.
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

	// The API stores "authenticated" as unset; omitting it means the same.
	if s, known := knownString(config.AuthenticationState); known && s == "authenticated" {
		storedAsUnset(path.Root("authentication_state"), `authentication_state = "authenticated"`,
			"authentication_state", &resp.Diagnostics)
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

	validatePrelogin(config.AuthenticationState, preloginRule{
		mode:          config.Mode,
		scope:         scope,
		applications:  applications,
		access:        access,
		loginControls: loginControls,
		dataControls:  dataControls,
		tracking:      tracking,
	}, &resp.Diagnostics)
}

var loginControlNames = []string{"form_login", "idp_login", "passkey_login", "social_login"}

// dlp_profile_id is deliberately absent: it names a profile rather than being a
// control, and the API does not count it either.
var dataControlNames = []string{
	"camera", "clipboard", "developer_tools_on_web_pages", "file_protection",
	"gen_aiprompt", "live_page_scanning", "malicious_file_protection", "microphone",
	"print", "read_only_webpage", "screenshot", "typing_guard",
	"web_user_interaction", "webpage_data_masking", "webpage_watermarking",
}

var tenantConditionProviders = []string{
	"aws", "claudeai", "github", "google", "google_cloud_console",
	"microsoft365", "openai", "slack",
}

func validateLoginControls(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	requireOneOf(loginControls, path.Root("login_controls"), loginControlNames,
		"Empty login controls",
		"login_controls is set but configures no control. Remove the block, or "+
			"configure at least one of form_login, idp_login, passkey_login or social_login.",
		diags)
}

func validateDataControls(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	requireOneOf(dataControls, path.Root("data_controls"), dataControlNames,
		"Empty data controls",
		"data_controls is set but configures no control. Remove the block, or configure "+
			"at least one control.\n\ndlp_profile_id on its own is not enough: it selects a "+
			"data profile for the controls to use, so it has to accompany one.",
		diags)

	fileProtection, ok := nested(dataControls, "file_protection")
	if !ok {
		return
	}
	requireOneOf(fileProtection, path.Root("data_controls").AtName("file_protection"),
		[]string{"file_download", "file_upload"},
		"Empty file protection",
		"data_controls.file_protection is set but configures neither direction. Remove the "+
			"block, or configure file_download, file_upload, or both.",
		diags)

	validateFileTypeFilter(fileProtection, "file_download", diags)
	validateFileTypeFilter(fileProtection, "file_upload", diags)
	validateFileDirection(fileProtection, "file_download", "before_download", diags)
	validateFileDirection(fileProtection, "file_upload", "before_upload", diags)
}

func validateFileTypeFilter(fileProtection basetypes.ObjectValue, direction string, diags *diag.Diagnostics) {
	d, ok := nested(fileProtection, direction)
	if !ok {
		return
	}
	filter, ok := nested(d, "file_type_filter")
	if !ok {
		return
	}
	requireOneOf(filter,
		path.Root("data_controls").AtName("file_protection").AtName(direction).AtName("file_type_filter"),
		[]string{"predefined_types", "custom_extensions"},
		"Empty file type filter",
		"data_controls.file_protection."+direction+".file_type_filter names no file types. "+
			"Configure predefined_types, custom_extensions, or both.",
		diags)
}

func validateTenantConditions(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	tenantConditions, ok := nested(applications, "tenant_conditions")
	if !ok {
		return
	}
	requireOneOf(tenantConditions, path.Root("applications").AtName("tenant_conditions"),
		tenantConditionProviders,
		"Empty tenant conditions",
		"applications.tenant_conditions is set but names no provider. Remove the block, or "+
			"configure at least one of aws, claudeai, github, google, google_cloud_console, "+
			"microsoft365, openai or slack.",
		diags)
}

// A null or unknown parent yields false, which is what keeps callers from
// reporting on a block that is not there yet.
func nested(parent basetypes.ObjectValue, name string) (basetypes.ObjectValue, bool) {
	if parent.IsNull() || parent.IsUnknown() {
		return basetypes.ObjectValue{}, false
	}
	o, ok := parent.Attributes()[name].(basetypes.ObjectValue)
	if !ok || o.IsNull() || o.IsUnknown() {
		return basetypes.ObjectValue{}, false
	}
	return o, true
}

// Attributes outside names are ignored, which is how data_controls discounts
// dlp_profile_id.
func requireOneOf(obj basetypes.ObjectValue, at path.Path, names []string, summary, detail string, diags *diag.Diagnostics) {
	if obj.IsNull() || obj.IsUnknown() {
		return
	}

	// An unknown attribute is not null, so this returns on one without a separate
	// case: it may yet resolve to a value, and reporting now would fail a
	// configuration that is valid.
	attrs := obj.Attributes()
	for _, name := range names {
		if v, ok := attrs[name]; ok && !v.IsNull() {
			return
		}
	}

	diags.AddAttributeError(at, summary, detail)
}

// A typo in the lists above would read as "not configured" and let a bad
// configuration through, so fail at startup instead.
func init() {
	ctx := context.Background()
	assert := func(object string, attrTypes map[string]attr.Type, names []string) {
		for _, name := range names {
			if _, ok := attrTypes[name]; !ok {
				panic("accessanddatarule: " + name + " is not an attribute of " + object)
			}
		}
	}
	assert("login_controls", gen.LoginControlsValue{}.AttributeTypes(ctx), loginControlNames)
	assert("data_controls", gen.DataControlsValue{}.AttributeTypes(ctx), dataControlNames)
	assert("applications.tenant_conditions", gen.TenantConditionsValue{}.AttributeTypes(ctx), tenantConditionProviders)
}

// --- applications ---------------------------------------------------------

var applicationSegments = []string{"saas", "private", "non_web", "local_desktop", "application_groups"}

// Not RequiredTogether: access_mode is always set, which would demand specific
// on every segment.
func validateApplicationSegments(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	for _, name := range applicationSegments {
		segment, ok := nested(applications, name)
		if !ok {
			continue
		}
		at := path.Root("applications").AtName(name)
		attrs := segment.Attributes()
		mode, known := knownString(attrs["access_mode"])
		if !known {
			continue
		}
		specific := attrs["specific"]

		switch {
		case mode == "specific" && isNullFor(specific):
			diags.AddAttributeError(at, "Missing application selection",
				"applications."+name+" sets access_mode = \"specific\" but names no applications. "+
					"Add a specific block, or choose another access_mode.")
		case mode != "specific" && isSet(specific):
			diags.AddAttributeError(at, "Unused application selection",
				"applications."+name+" names specific applications but sets access_mode = "+
					strconv.Quote(mode)+", which ignores them.\n\nSet access_mode = \"specific\" to "+
					"apply to the named applications, or remove the specific block.")
		}

		if name == "saas" {
			if specific, ok := nested(segment, "specific"); ok {
				validateURLs(specific.Attributes()["urls"], at.AtName("specific").AtName("urls"), diags)
			}
		}
		if name != "non_web" {
			continue
		}
		// false as well as true: the API drops the field under "none", so either
		// value would come back null and fail the apply.
		if mode == "none" && isSet(attrs["allow_manual_connection"]) {
			diags.AddAttributeError(at.AtName("allow_manual_connection"),
				"Manual connection without non-web access",
				"applications.non_web sets allow_manual_connection while access_mode = \"none\", "+
					"so no non-web application is in scope to connect to. Remove allow_manual_connection.")
		}
	}
}

// --- access ---------------------------------------------------------------

func validateAccess(access basetypes.ObjectValue, diags *diag.Diagnostics) {
	if access.IsNull() || access.IsUnknown() {
		return
	}
	attrs := access.Attributes()
	at := path.Root("access")
	action, actionKnown := knownString(attrs["action"])

	only := func(field, want string) {
		if !actionKnown || action == want || isAbsent(attrs[field]) {
			return
		}
		diags.AddAttributeError(at.AtName(field), "Unused access setting",
			"access."+field+" applies only when action = "+strconv.Quote(want)+
				", but action is "+strconv.Quote(action)+".")
	}

	only("user_prompt", "prompt")
	only("custom_dialog_text", "block")
	only("enforce_redirect", "redirect")
	only("enforce_redirect_dialog_text", "redirect")

	if actionKnown && action == "redirect" && isNullFor(attrs["enforce_redirect"]) {
		diags.AddAttributeError(at.AtName("enforce_redirect"), "Missing redirect target",
			"access sets action = \"redirect\" but configures no enforce_redirect, so there is "+
				"nowhere to redirect to.")
	}

	if prompt, ok := nested(access, "user_prompt"); ok {
		promptAttrs := prompt.Attributes()
		if mode, known := knownString(promptAttrs["mode"]); known && mode == "none" &&
			!isAbsent(promptAttrs["duration_minutes"]) {
			diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
				"Unused prompt duration",
				"access.user_prompt sets duration_minutes while mode = \"none\", which shows no "+
					"prompt, so there is no window to keep.")
		}
	}

	if !isAbsent(attrs["authentication_duration_minutes"]) && isFalse(attrs["mfa_required"]) {
		diags.AddAttributeError(at.AtName("authentication_duration_minutes"),
			"Authentication window without MFA",
			"access.authentication_duration_minutes sets how long an MFA challenge lasts, so it "+
				"applies only when mfa_required = true.")
	}

	// The API drops the whole object when redirect_to_prisma_browser is false.
	if browser, ok := nested(access, "open_in_prisma_browser"); ok && isFalse(browser.Attributes()["redirect_to_prisma_browser"]) {
		diags.AddAttributeError(at.AtName("open_in_prisma_browser").AtName("redirect_to_prisma_browser"),
			"Value stored as unset",
			"The API stores access.open_in_prisma_browser with redirect_to_prisma_browser = false as unset, "+
				"so it would not match this configuration after apply. Remove open_in_prisma_browser "+
				"to get the same result.")
	}

	// Both directions turn on the literal value "custom", so an unknown
	// address_bar_label settles nothing and neither rule fires.
	label, labelKnown := knownString(attrs["address_bar_label"])
	if !labelKnown {
		return
	}
	switch {
	case label == "custom" && isNullFor(attrs["custom_label"]):
		diags.AddAttributeError(at.AtName("custom_label"), "Missing custom label",
			"access sets address_bar_label = \"custom\" but configures no custom_label, so the "+
				"address bar has nothing to show.")
	case label != "custom" && isSet(attrs["custom_label"]):
		diags.AddAttributeError(at.AtName("custom_label"), "Unused custom label",
			"access.custom_label is shown only when address_bar_label = \"custom\", but "+
				"address_bar_label is "+strconv.Quote(label)+".")
	}
}

// --- tracking --------------------------------------------------------------

// anonymized is a level too, and deliberately absent below: the API treats it
// as neither on nor enhanced.
const (
	logLevelOff      = "off"
	logLevelOn       = "on"
	logLevelEnhanced = "enhanced"
)

func validateTracking(tracking, dataControls, access basetypes.ObjectValue, diags *diag.Diagnostics) {
	if tracking.IsNull() || tracking.IsUnknown() {
		return
	}
	attrs := tracking.Attributes()
	at := path.Root("tracking")
	level, levelKnown := knownString(attrs["log_level"])

	if levelKnown && level == logLevelOff && isTrue(attrs["session_recording"]) {
		diags.AddAttributeError(at.AtName("log_level"), "Session recording without logging",
			"tracking sets session_recording = true while log_level = \"off\". Recording a session "+
				"is a form of logging, so the rule would record nothing.")
	}

	onlyAtLevels := func(field string, levels ...string) {
		if !levelKnown || isAbsent(attrs[field]) || slices.Contains(levels, level) {
			return
		}
		quoted := make([]string, 0, len(levels))
		for _, l := range levels {
			quoted = append(quoted, strconv.Quote(l))
		}
		diags.AddAttributeError(at.AtName(field), "Unused tracking setting",
			"tracking."+field+" applies only when log_level is "+strings.Join(quoted, " or ")+
				", but log_level is "+strconv.Quote(level)+".")
	}

	onlyAtLevels("should_log_query_params", logLevelOn)
	onlyAtLevels("evidence_type", logLevelEnhanced)
	onlyAtLevels("should_log_gen_ai_prompt", logLevelOn, logLevelEnhanced)
	onlyAtLevels("data_snippet", logLevelOn, logLevelEnhanced)
	onlyAtLevels("evidence_storage", logLevelOn, logLevelEnhanced)

	if isSet(attrs["should_log_gen_ai_prompt"]) && isAbsentIn(dataControls, "gen_aiprompt") {
		diags.AddAttributeError(at.AtName("should_log_gen_ai_prompt"), "Missing GenAI prompt control",
			"tracking.should_log_gen_ai_prompt logs the prompts the gen_aiprompt data control "+
				"inspects, so it needs data_controls.gen_aiprompt to be configured.")
	}

	// data_snippet and evidence_storage capture matched content, which only
	// exists when something scans for it and the request was not blocked outright.
	if !isTrue(attrs["data_snippet"]) && !isTrue(attrs["evidence_storage"]) {
		return
	}
	if action, known := knownString(access.Attributes()["action"]); known && action == "block" {
		diags.AddAttributeError(at, "Content scanning on a block rule",
			"tracking.data_snippet and tracking.evidence_storage record the content a rule "+
				"matched, but access.action = \"block\" stops the request before there is any.")
	}
	if isAbsentIn(dataControls, "dlp_profile_id") {
		diags.AddAttributeError(at, "Content scanning without a data profile",
			"tracking.data_snippet and tracking.evidence_storage record the content a rule "+
				"matched, so they need data_controls.dlp_profile_id to say what to look for.")
	}
}

// --- pre-login -------------------------------------------------------------

type preloginRule struct {
	mode          basetypes.StringValue
	scope         basetypes.ObjectValue
	applications  basetypes.ObjectValue
	access        basetypes.ObjectValue
	loginControls basetypes.ObjectValue
	dataControls  basetypes.ObjectValue
	tracking      basetypes.ObjectValue
}

// A pre-login rule may set action and nothing else.
var preloginAccessExtras = []string{
	"address_bar_label", "authentication_duration_minutes", "custom_dialog_text",
	"custom_label", "enforce_redirect", "enforce_redirect_dialog_text", "mfa_required",
	"open_in_prisma_browser", "user_prompt", "webpage_frame",
}

// GET reports log_level "off" and a false session_recording for a pre-login
// rule, so both have to round-trip.
var preloginTrackingExtras = []string{
	"data_snippet", "evidence_storage", "evidence_type",
	"should_log_gen_ai_prompt", "should_log_query_params",
}

// A pre-login rule applies to anonymous users, so most of the model has nothing
// to act on: no identity to scope by, no session to log, no signed-in context.
func validatePrelogin(state basetypes.StringValue, rule preloginRule, diags *diag.Diagnostics) {
	if s, known := knownString(state); !known || s != "unauthenticated" {
		return
	}

	if scopeHasConditions(rule.scope) {
		diags.AddAttributeError(path.Root("scope"), "Scope on a pre-login rule",
			"scope cannot be set when authentication_state = \"unauthenticated\". A pre-login rule "+
				"applies to anonymous users, who match no scope condition.")
	}

	if mode, known := knownString(rule.mode); known && mode == "monitor" {
		diags.AddAttributeError(path.Root("mode"), "Monitor mode on a pre-login rule",
			"mode = \"monitor\" is not allowed when authentication_state = \"unauthenticated\". "+
				"Use \"active\" or \"disabled\".")
	}

	validatePreloginApplications(rule.applications, diags)
	validatePreloginAccess(rule.access, diags)

	if !rule.loginControls.IsNull() {
		diags.AddAttributeError(path.Root("login_controls"), "Login controls on a pre-login rule",
			"login_controls govern how a user signs in, so they cannot apply when "+
				"authentication_state = \"unauthenticated\".")
	}
	if !rule.dataControls.IsNull() {
		diags.AddAttributeError(path.Root("data_controls"), "Data controls on a pre-login rule",
			"data_controls are not allowed when authentication_state = \"unauthenticated\".")
	}

	validatePreloginTracking(rule.tracking, diags)
}

func validatePreloginApplications(applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	if applications.IsNull() || applications.IsUnknown() {
		return
	}
	at := path.Root("applications")

	for _, name := range []string{"private", "non_web", "local_desktop"} {
		segment, ok := nested(applications, name)
		if !ok {
			continue
		}
		mode, known := knownString(segment.Attributes()["access_mode"])
		manual := name == "non_web" && isTrue(segment.Attributes()["allow_manual_connection"])
		if (known && mode != "none") || manual {
			diags.AddAttributeError(at.AtName(name), "Non-SaaS application on a pre-login rule",
				"only saas and application_groups can be configured when authentication_state = "+
					"\"unauthenticated\". Set applications."+name+".access_mode = \"none\".")
		}
	}

	if _, ok := nested(applications, "tenant_conditions"); ok {
		diags.AddAttributeError(at.AtName("tenant_conditions"), "Tenant conditions on a pre-login rule",
			"tenant_conditions match a signed-in account's tenant, which an anonymous user "+
				"does not have.")
	}

	if saas, ok := nested(applications, "saas"); ok {
		if specific, ok := nested(saas, "specific"); ok {
			if classes := specific.Attributes()["web_classifications"]; !isAbsent(classes) {
				diags.AddAttributeError(at.AtName("saas").AtName("specific").AtName("web_classifications"),
					"Web classifications on a pre-login rule",
					"web_classifications are not allowed when authentication_state = \"unauthenticated\".")
			}
		}
	}

	// A pre-login rule still has to say what it applies to.
	saasActive := false
	if saas, ok := nested(applications, "saas"); ok {
		if mode, known := knownString(saas.Attributes()["access_mode"]); !known || mode != "none" {
			saasActive = true
		}
	}
	groupsActive := false
	if groups, ok := nested(applications, "application_groups"); ok {
		if mode, known := knownString(groups.Attributes()["access_mode"]); !known || mode == "specific" {
			groupsActive = true
		}
	}
	if !saasActive && !groupsActive {
		diags.AddAttributeError(at, "Pre-login rule applies to nothing",
			"a pre-login rule must name at least one saas application, set saas.access_mode = "+
				"\"any\", or configure application_groups.")
	}
}

func validatePreloginAccess(access basetypes.ObjectValue, diags *diag.Diagnostics) {
	if access.IsNull() || access.IsUnknown() {
		return
	}
	attrs := access.Attributes()
	at := path.Root("access")

	if action, known := knownString(attrs["action"]); known && action != "allow" && action != "block" {
		diags.AddAttributeError(at.AtName("action"), "Unsupported action on a pre-login rule",
			"access.action must be \"allow\" or \"block\" when authentication_state = "+
				"\"unauthenticated\"; "+strconv.Quote(action)+" is not allowed.")
	}

	for _, name := range preloginAccessExtras {
		if isAbsent(attrs[name]) || (name == "mfa_required" && isFalse(attrs[name])) {
			continue
		}
		diags.AddAttributeError(at.AtName(name), "Access control on a pre-login rule",
			"only access.action may be set when authentication_state = \"unauthenticated\". "+
				"Remove access."+name+".")
	}
}

func validatePreloginTracking(tracking basetypes.ObjectValue, diags *diag.Diagnostics) {
	if tracking.IsNull() || tracking.IsUnknown() {
		return
	}
	attrs := tracking.Attributes()
	at := path.Root("tracking")

	if level, known := knownString(attrs["log_level"]); known && level != logLevelOff {
		diags.AddAttributeError(at.AtName("log_level"), "Logging on a pre-login rule",
			"tracking.log_level must be \"off\" when authentication_state = \"unauthenticated\": "+
				"there is no signed-in user to attribute activity to.")
	}
	if isTrue(attrs["session_recording"]) {
		diags.AddAttributeError(at.AtName("session_recording"), "Session recording on a pre-login rule",
			"tracking.session_recording must be false when authentication_state = \"unauthenticated\".")
	}
	for _, name := range preloginTrackingExtras {
		if isAbsent(attrs[name]) {
			continue
		}
		diags.AddAttributeError(at.AtName(name), "Tracking setting on a pre-login rule",
			"a pre-login rule may only set tracking.log_level to \"off\" and tracking."+
				"session_recording to false. Remove tracking."+name+".")
	}
}

// An all-"any" scope reads as no scope, which lets a GET response be fed back
// into a pre-login configuration.
func scopeHasConditions(scope basetypes.ObjectValue) bool {
	if scope.IsNull() || scope.IsUnknown() {
		return false
	}
	for _, dimension := range scope.Attributes() {
		o, ok := dimension.(basetypes.ObjectValue)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		// Only the id sets count. is_any is a bool and fails the assertion, which
		// is what makes an all-"any" scope read as no scope.
		for _, v := range o.Attributes() {
			ids, ok := v.(basetypes.SetValue)
			if !ok || ids.IsNull() {
				continue
			}
			if ids.IsUnknown() || len(ids.Elements()) > 0 {
				return true
			}
		}
	}
	return false
}

// --- value helpers ---------------------------------------------------------
//
// Unknown is never a violation: it may yet resolve to a compliant value.

// For rules that fire on presence: an unknown counts as absent.
func isAbsent(v attr.Value) bool { return v == nil || v.IsNull() || v.IsUnknown() }

// Definitely there.
func isSet(v attr.Value) bool { return v != nil && !v.IsNull() && !v.IsUnknown() }

// Definitely not there. Not the negation of isSet: an unknown is neither.
func isNullFor(v attr.Value) bool { return v == nil || v.IsNull() }

func knownString(v attr.Value) (string, bool) {
	s, ok := v.(basetypes.StringValue)
	if !ok || s.IsNull() || s.IsUnknown() {
		return "", false
	}
	return s.ValueString(), true
}

func isTrue(v attr.Value) bool {
	b, ok := v.(basetypes.BoolValue)
	return ok && !b.IsNull() && !b.IsUnknown() && b.ValueBool()
}

// False or left out. Unknown is neither, so a rule reading it stays quiet.
func isFalse(v attr.Value) bool {
	b, ok := v.(basetypes.BoolValue)
	if !ok {
		return false
	}
	return b.IsNull() || (!b.IsUnknown() && !b.ValueBool())
}

// Separate from knownStrings because some lists hold objects — selectors does,
// and reading it as strings makes a populated list look empty.
func listLength(v attr.Value) (int, bool) {
	l, ok := v.(basetypes.ListValue)
	if !ok || l.IsUnknown() {
		return 0, false
	}
	return len(l.Elements()), true
}

// False when the list or any entry is unknown. For rules that compare entries.
func knownStrings(v attr.Value) ([]string, bool) {
	l, ok := v.(basetypes.ListValue)
	if !ok || l.IsUnknown() {
		return nil, false
	}
	out := make([]string, 0, len(l.Elements()))
	for _, e := range l.Elements() {
		s, ok := e.(basetypes.StringValue)
		if !ok || s.IsNull() || s.IsUnknown() {
			return nil, false
		}
		out = append(out, s.ValueString())
	}
	return out, true
}

// For rules that fire on absence: an unknown object or attribute reads as
// "cannot tell yet" rather than "missing".
func isAbsentIn(obj basetypes.ObjectValue, name string) bool {
	if obj.IsNull() {
		return true
	}
	if obj.IsUnknown() {
		return false
	}
	return isNullFor(obj.Attributes()[name])
}

// --- login controls --------------------------------------------------------
//

func unusedUnder(at path.Path, control, field, action, when string, diags *diag.Diagnostics) {
	diags.AddAttributeError(at.AtName(field), "Unused "+control+" setting",
		"login_controls."+control+"."+field+" "+when+", but action is "+
			strconv.Quote(action)+", which ignores it.")
}

// The "0" window surprises: data controls accept it, login prompts do not.
func validateLoginUserPrompt(control basetypes.ObjectValue, at path.Path, name string, diags *diag.Diagnostics) {
	prompt, ok := nested(control, "user_prompt")
	if !ok {
		return
	}
	attrs := prompt.Attributes()
	duration, durationKnown := knownString(attrs["duration_minutes"])
	if !durationKnown {
		return
	}
	if mode, known := knownString(attrs["mode"]); known && mode == "none" {
		diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
			"Unused prompt duration",
			"login_controls."+name+".user_prompt sets duration_minutes while mode = \"none\", "+
				"which shows no prompt, so there is no window to keep.")
	}
	if duration == "0" {
		diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
			"Unsupported prompt duration",
			"login_controls."+name+".user_prompt sets duration_minutes = \"0\", which a login "+
				"prompt cannot hold. The shortest supported window is \"10\".\n\nData controls do "+
				"accept \"0\"; login controls do not.")
	}
}

func validateFormLogin(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	control, ok := nested(loginControls, "form_login")
	if !ok {
		return
	}
	at := path.Root("login_controls").AtName("form_login")
	attrs := control.Attributes()
	validateLoginUserPrompt(control, at, "form_login", diags)

	action, known := knownString(attrs["action"])
	if !known {
		return
	}
	namesDomains := action == "allowSpecificDomains" || action == "blockSpecificDomains"
	domains, domainsKnown := listLength(attrs["domains"])

	switch {
	case namesDomains && domainsKnown && domains == 0:
		diags.AddAttributeError(at.AtName("domains"), "Missing domains",
			"login_controls.form_login sets action = "+strconv.Quote(action)+" but names no "+
				"domains, so the rule would match nothing.")
	case !namesDomains && domainsKnown && domains > 0:
		diags.AddAttributeError(at.AtName("domains"), "Unused domains",
			"login_controls.form_login names domains while action = "+strconv.Quote(action)+
				", which applies to every domain.")
	}

	if action == "allowAll" {
		if isSet(attrs["custom_dialog_text"]) {
			unusedUnder(at, "form_login", "custom_dialog_text", action, "is shown when a login is stopped", diags)
		}
		if isSet(attrs["user_prompt"]) {
			unusedUnder(at, "form_login", "user_prompt", action, "prompts before a login is stopped", diags)
		}
	}
	if action == "blockAll" {
		if isTrue(attrs["mfa_required"]) {
			unusedUnder(at, "form_login", "mfa_required", action, "challenges a login that proceeds", diags)
		}
		if isTrue(attrs["account_protection"]) {
			unusedUnder(at, "form_login", "account_protection", action, "protects a login that proceeds", diags)
		}
	}
	if isTrue(attrs["shared_account_protection"]) && !isTrue(attrs["account_protection"]) &&
		!attrs["account_protection"].IsUnknown() {
		diags.AddAttributeError(at.AtName("shared_account_protection"),
			"Shared account protection without account protection",
			"login_controls.form_login.shared_account_protection extends account_protection, so it "+
				"needs account_protection = true.")
	}
}

func validateIdpLogin(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	control, ok := nested(loginControls, "idp_login")
	if !ok {
		return
	}
	at := path.Root("login_controls").AtName("idp_login")
	attrs := control.Attributes()
	validateLoginUserPrompt(control, at, "idp_login", diags)

	// Providers are compared after trimming and lowercasing, so a schema
	// uniqueItems would miss "Okta.com" against " okta.com ".
	if providers, known := knownStrings(attrs["providers"]); known {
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

	action, known := knownString(attrs["action"])
	if !known {
		return
	}
	namesProviders := action == "allowSpecific" || action == "blockSpecific"
	providers, providersKnown := listLength(attrs["providers"])

	switch {
	case namesProviders && providersKnown && providers == 0:
		diags.AddAttributeError(at.AtName("providers"), "Missing providers",
			"login_controls.idp_login sets action = "+strconv.Quote(action)+" but names no "+
				"providers, so the rule would match nothing.")
	case !namesProviders && providersKnown && providers > 0:
		diags.AddAttributeError(at.AtName("providers"), "Unused providers",
			"login_controls.idp_login names providers while action = "+strconv.Quote(action)+
				", which applies to every provider.")
	}

	if action != "allowAll" {
		return
	}
	if isSet(attrs["user_prompt"]) {
		unusedUnder(at, "idp_login", "user_prompt", action, "prompts before a login is stopped", diags)
	}
	if isSet(attrs["custom_dialog_text"]) {
		unusedUnder(at, "idp_login", "custom_dialog_text", action, "is shown when a login is stopped", diags)
	}
}

func validateSocialLogin(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	control, ok := nested(loginControls, "social_login")
	if !ok {
		return
	}
	at := path.Root("login_controls").AtName("social_login")
	attrs := control.Attributes()
	validateLoginUserPrompt(control, at, "social_login", diags)

	providers, providersKnown := knownStrings(attrs["providers"])
	googleDomains, googleKnown := knownStrings(attrs["google_allowed_domains"])

	// google_allowed_domains narrows the google provider, so it needs google to
	// be one of the providers named.
	if googleKnown && len(googleDomains) > 0 && providersKnown && !slices.Contains(providers, "google") {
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

	action, known := knownString(attrs["action"])
	if !known {
		return
	}
	switch {
	case action == "blockSpecific" && providersKnown && len(providers) == 0:
		diags.AddAttributeError(at.AtName("providers"), "Missing providers",
			"login_controls.social_login sets action = \"blockSpecific\" but names no providers, "+
				"so the rule would block nothing.")
	case action == "allowAll" && providersKnown && len(providers) > 0:
		diags.AddAttributeError(at.AtName("providers"), "Unused providers",
			"login_controls.social_login names providers while action = \"allowAll\", which "+
				"applies to every provider.")
	}

	if action == "allowAll" {
		if isSet(attrs["user_prompt"]) {
			unusedUnder(at, "social_login", "user_prompt", action, "prompts before a login is stopped", diags)
		}
		if isSet(attrs["custom_dialog_text"]) {
			unusedUnder(at, "social_login", "custom_dialog_text", action, "is shown when a login is stopped", diags)
		}
	}
	if action == "blockSpecific" && isTrue(attrs["mfa_required"]) {
		unusedUnder(at, "social_login", "mfa_required", action, "challenges a login that proceeds", diags)
	}
}

func validatePasskeyLogin(loginControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	control, ok := nested(loginControls, "passkey_login")
	if !ok {
		return
	}
	at := path.Root("login_controls").AtName("passkey_login")
	attrs := control.Attributes()
	validateLoginUserPrompt(control, at, "passkey_login", diags)

	action, known := knownString(attrs["action"])
	if !known {
		return
	}
	if action == "block" && isTrue(attrs["mfa_required"]) {
		unusedUnder(at, "passkey_login", "mfa_required", action, "challenges a login that proceeds", diags)
	}
	if action != "allow" {
		return
	}
	if isSet(attrs["user_prompt"]) {
		unusedUnder(at, "passkey_login", "user_prompt", action, "prompts before a login is stopped", diags)
	}
	if isSet(attrs["custom_dialog_text"]) {
		unusedUnder(at, "passkey_login", "custom_dialog_text", action, "is shown when a login is stopped", diags)
	}
}

// --- data controls ---------------------------------------------------------

// Unlike a login prompt, "0" is a legal window here.
func dataPromptOnly(control basetypes.ObjectValue, at path.Path, name, allowedAction string, diags *diag.Diagnostics) {
	prompt, ok := nested(control, "user_prompt")
	if !ok {
		return
	}
	if action, known := knownString(control.Attributes()["action"]); known && action != allowedAction {
		diags.AddAttributeError(at.AtName("user_prompt"), "Unused prompt",
			"data_controls."+name+".user_prompt applies only when action = "+
				strconv.Quote(allowedAction)+", but it is "+strconv.Quote(action)+".")
	}
	promptAttrs := prompt.Attributes()
	if isAbsent(promptAttrs["duration_minutes"]) {
		return
	}
	if mode, known := knownString(promptAttrs["mode"]); known && mode != "adminApproval" {
		diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
			"Unused prompt duration",
			"data_controls."+name+".user_prompt.duration_minutes is the window an approval "+
				"lasts, so it applies only when mode = \"adminApproval\"; it is "+
				strconv.Quote(mode)+".")
	}
}

func disabledTakesNothing(control basetypes.ObjectValue, at path.Path, name string, fields []string, diags *diag.Diagnostics) {
	action, known := knownString(control.Attributes()["action"])
	if !known || action != "disable" {
		return
	}
	attrs := control.Attributes()
	for _, field := range fields {
		if !isSet(attrs[field]) {
			continue
		}
		diags.AddAttributeError(at.AtName(field), "Unused control setting",
			"data_controls."+name+"."+field+" has no effect while action = \"disable\".")
	}
}

func validateClipboard(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	clipboard, ok := nested(dataControls, "clipboard")
	if !ok {
		return
	}
	at := path.Root("data_controls").AtName("clipboard")

	// A prompt is only meaningful on the restrictive action, and which that is
	// depends on the direction: blocking a copy-out can be bypassed, and an
	// allowed paste-in can be warned about.
	anyConfigured, anyActive, allKnown := false, false, true
	for _, direction := range []struct{ name, promptAction string }{
		{"data_out", "block"},
		{"data_in", "allow"},
	} {
		side, ok := nested(clipboard, direction.name)
		if !ok {
			continue
		}
		anyConfigured = true
		validateClipboardDirection(side, at.AtName(direction.name), direction.name, direction.promptAction, diags)

		active := side.Attributes()["active"]
		if active.IsUnknown() {
			allKnown = false
		}
		if isTrue(active) {
			anyActive = true
		}
	}

	if !anyConfigured && !anyActive && allKnown {
		diags.AddAttributeError(at, "Clipboard control does nothing",
			"data_controls.clipboard sets active = false in both directions, so it governs "+
				"nothing. Set data_in.active or data_out.active to true, or remove the control.")
	}
}

func validateClipboardDirection(side basetypes.ObjectValue, at path.Path, name, promptAction string, diags *diag.Diagnostics) {
	attrs := side.Attributes()
	full := "clipboard." + name

	if isFalse(attrs["active"]) {
		storedAsUnset(at.AtName("active"), "data_controls."+full+" with active = false", "data_controls."+full, diags)
		return
	}
	if !isTrue(attrs["active"]) {
		return
	}

	if isNullFor(attrs["action"]) {
		diags.AddAttributeError(at.AtName("action"), "Missing clipboard action",
			"data_controls."+full+" is active but sets no action, so it does not say what to do.")
	}

	action, known := knownString(attrs["action"])
	if !known {
		return
	}
	if action != "block" && isSet(attrs["exclude_omnibox"]) {
		diags.AddAttributeError(at.AtName("exclude_omnibox"), "Unused clipboard exclusion",
			"data_controls."+full+".exclude_omnibox exempts the address bar from a block, so it "+
				"applies only when action = \"block\".")
	}
	rejectNonePrompt(side, at, "data_controls."+full, diags)
	if prompt, ok := nested(side, "user_prompt"); ok {
		if mode, modeKnown := knownString(prompt.Attributes()["mode"]); modeKnown && mode != "none" &&
			action != promptAction {
			diags.AddAttributeError(at.AtName("user_prompt"), "Unused clipboard prompt",
				"data_controls."+full+".user_prompt applies only when action = "+
					strconv.Quote(promptAction)+", but it is "+strconv.Quote(action)+".")
		}
		promptAttrs := prompt.Attributes()
		if isAbsent(promptAttrs["duration_minutes"]) {
			return
		}
		mode, modeKnown := knownString(promptAttrs["mode"])
		if !modeKnown {
			return
		}
		if mode != "none" && mode != "adminApproval" {
			diags.AddAttributeError(at.AtName("user_prompt").AtName("duration_minutes"),
				"Unused prompt duration",
				"data_controls."+full+".user_prompt.duration_minutes is the window an approval "+
					"lasts, so it applies only when mode = \"adminApproval\".")
		}
	}
}

// Providers configured outside this product, so the rule has to name one.
var scanProfileProviders = []string{"opswatMetaDefenderCore", "yazamtech", "votiro"}

func validateMaliciousFileProtection(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	control, ok := nested(dataControls, "malicious_file_protection")
	if !ok {
		return
	}
	at := path.Root("data_controls").AtName("malicious_file_protection")
	attrs := control.Attributes()

	disabledTakesNothing(control, at, "malicious_file_protection", []string{
		"detection_action", "provider", "scan_configuration_id", "scan_downloads", "scan_uploads",
		"block_on_scan_error", "block_oversized_files", "block_unsupported_file_types",
		"custom_dialog_text",
	}, diags)

	action, known := knownString(attrs["action"])
	if !known || action != "enable" {
		return
	}

	if isNullFor(attrs["detection_action"]) {
		diags.AddAttributeError(at.AtName("detection_action"), "Missing detection action",
			"data_controls.malicious_file_protection is enabled but sets no detection_action, so "+
				"it does not say what to do with a detection.")
	}
	if isNullFor(attrs["provider"]) {
		diags.AddAttributeError(at.AtName("provider"), "Missing scan provider",
			"data_controls.malicious_file_protection is enabled but names no provider, so there "+
				"is nothing to scan with.")
	}
	if isFalse(attrs["scan_downloads"]) && isFalse(attrs["scan_uploads"]) &&
		!attrs["scan_downloads"].IsUnknown() && !attrs["scan_uploads"].IsUnknown() {
		diags.AddAttributeError(at, "Nothing to scan",
			"data_controls.malicious_file_protection is enabled but scans neither downloads nor "+
				"uploads. Set scan_downloads or scan_uploads to true.")
	}

	if provider, known := knownString(attrs["provider"]); known {
		needsProfile := slices.Contains(scanProfileProviders, provider)
		configured := isSet(attrs["scan_configuration_id"])
		switch {
		case needsProfile && isNullFor(attrs["scan_configuration_id"]):
			diags.AddAttributeError(at.AtName("scan_configuration_id"), "Missing scan configuration",
				"provider "+strconv.Quote(provider)+" is configured outside this product, so "+
					"data_controls.malicious_file_protection.scan_configuration_id has to name its "+
					"configuration.")
		case !needsProfile && configured:
			diags.AddAttributeError(at.AtName("scan_configuration_id"), "Unused scan configuration",
				"provider "+strconv.Quote(provider)+" carries its own configuration, so "+
					"data_controls.malicious_file_protection.scan_configuration_id does not apply.")
		}
	}

	// detectOnly reports without stopping anything, so the block-on-* settings
	// have nothing to act on.
	if detection, known := knownString(attrs["detection_action"]); known && detection == "detectOnly" {
		for _, field := range []string{"block_on_scan_error", "block_oversized_files", "block_unsupported_file_types"} {
			if !isSet(attrs[field]) {
				continue
			}
			diags.AddAttributeError(at.AtName(field), "Blocking under detect-only",
				"data_controls.malicious_file_protection."+field+" blocks a file, but "+
					"detection_action = \"detectOnly\" only reports.")
		}
	}
}

func validateScreenshot(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	control, ok := nested(dataControls, "screenshot")
	if !ok {
		return
	}
	at := path.Root("data_controls").AtName("screenshot")
	attrs := control.Attributes()
	dataPromptOnly(control, at, "screenshot", "allow", diags)

	action, known := knownString(attrs["action"])
	if !known {
		return
	}
	snipping := attrs["allow_browser_snipping_tool"]
	shareApps := attrs["allow_specific_screen_share_apps"]
	appIds, appIdsKnown := listLength(attrs["allowed_application_ids"])

	if action != "allowSpecific" {
		for _, field := range []string{"allow_browser_snipping_tool", "allow_specific_screen_share_apps"} {
			if !isSet(attrs[field]) {
				continue
			}
			diags.AddAttributeError(at.AtName(field), "Unused screenshot exception",
				"data_controls.screenshot."+field+" carves out an exception, so it applies only "+
					"when action = \"allowSpecific\"; it is "+strconv.Quote(action)+".")
		}
		if appIdsKnown && appIds > 0 {
			diags.AddAttributeError(at.AtName("allowed_application_ids"), "Unused screenshot exception",
				"data_controls.screenshot.allowed_application_ids applies only when action = "+
					"\"allowSpecific\"; it is "+strconv.Quote(action)+".")
		}
		return
	}

	if isFalse(snipping) && isFalse(shareApps) && !snipping.IsUnknown() && !shareApps.IsUnknown() {
		diags.AddAttributeError(at, "No screenshot exception",
			"data_controls.screenshot sets action = \"allowSpecific\" but carves out no "+
				"exception, which is the same as blocking. Set allow_browser_snipping_tool or "+
				"allow_specific_screen_share_apps to true.")
	}
	if isTrue(shareApps) && appIdsKnown && appIds == 0 {
		diags.AddAttributeError(at.AtName("allowed_application_ids"), "Missing allowed applications",
			"data_controls.screenshot allows specific screen-share apps but names none.")
	}
}

func validateWatermarking(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	control, ok := nested(dataControls, "webpage_watermarking")
	if !ok {
		return
	}
	at := path.Root("data_controls").AtName("webpage_watermarking")

	action, known := knownString(control.Attributes()["action"])
	if known && action == "disable" && isSet(control.Attributes()["settings"]) {
		diags.AddAttributeError(at.AtName("settings"), "Unused watermark settings",
			"data_controls.webpage_watermarking.settings style a watermark that action = "+
				"\"disable\" does not draw.")
	}

	settings, ok := nested(control, "settings")
	if !ok {
		return
	}
	attrs := settings.Attributes()
	logo, text, qr := attrs["show_company_logo"], attrs["show_text_details"], attrs["show_qr_code"]
	if logo.IsUnknown() || text.IsUnknown() || qr.IsUnknown() {
		return
	}

	// The API reads these three against the stored rule, not the request, so it
	// can reject an update that only turns one off. Only the case that is wrong
	// on the configuration alone is reported here.
	if isSet(logo) && isSet(text) && isSet(qr) && !isTrue(logo) && !isTrue(text) && !isTrue(qr) {
		diags.AddAttributeError(at.AtName("settings"), "Watermark shows nothing",
			"data_controls.webpage_watermarking.settings turn off show_company_logo, "+
				"show_text_details and show_qr_code, leaving an empty watermark. Set at least one.")
	}
}

func validateDataMasking(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	control, ok := nested(dataControls, "webpage_data_masking")
	if !ok {
		return
	}
	at := path.Root("data_controls").AtName("webpage_data_masking")
	attrs := control.Attributes()

	disabledTakesNothing(control, at, "webpage_data_masking",
		[]string{"mask_type", "visible_character_count", "user_prompt"}, diags)
	dataPromptOnly(control, at, "webpage_data_masking", "enable", diags)

	if action, known := knownString(attrs["action"]); known && action == "disable" {
		return
	}
	if isAbsent(attrs["visible_character_count"]) {
		return
	}
	maskType, known := knownString(attrs["mask_type"])
	switch {
	case isNullFor(attrs["mask_type"]):
		diags.AddAttributeError(at.AtName("visible_character_count"), "Visible characters without a mask type",
			"data_controls.webpage_data_masking.visible_character_count says how much of a value "+
				"to leave showing, so it needs mask_type = \"showFirst\" or \"showLast\".")
	case known && maskType == "maskAll":
		diags.AddAttributeError(at.AtName("visible_character_count"), "Visible characters under maskAll",
			"data_controls.webpage_data_masking.mask_type = \"maskAll\" hides the whole value, so "+
				"visible_character_count has nothing to leave showing.")
	}
}

var simpleControls = []struct {
	name     string
	disabled string
	fields   []string
}{
	{"typing_guard", "disable", []string{"user_prompt", "custom_dialog_text"}},
	{"read_only_webpage", "disable", []string{"allow_login_forms", "custom_dialog_text"}},
	{"live_page_scanning", "disable", []string{"custom_dialog_text"}},
}

func validateSimpleControls(dataControls basetypes.ObjectValue, diags *diag.Diagnostics) {
	for _, c := range simpleControls {
		control, ok := nested(dataControls, c.name)
		if !ok {
			continue
		}
		at := path.Root("data_controls").AtName(c.name)
		disabledTakesNothing(control, at, c.name, c.fields, diags)
		if c.name == "typing_guard" {
			dataPromptOnly(control, at, c.name, "enable", diags)
		}
	}

	if control, ok := nested(dataControls, "print"); ok {
		at := path.Root("data_controls").AtName("print")
		dataPromptOnly(control, at, "print", "allow", diags)
		rejectNonePrompt(control, at, "data_controls.print", diags)
	}

	// A dialog explains a block, so an allow has nothing to explain.
	if control, ok := nested(dataControls, "gen_aiprompt"); ok {
		if action, known := knownString(control.Attributes()["action"]); known && action == "allow" &&
			isSet(control.Attributes()["custom_dialog_text"]) {
			diags.AddAttributeError(path.Root("data_controls").AtName("gen_aiprompt").AtName("custom_dialog_text"),
				"Unused dialog text",
				"data_controls.gen_aiprompt.custom_dialog_text explains a block, but action = \"allow\".")
		}
	}

	// selectors name the page elements to remove, so enabling without them
	// removes nothing and disabling with them keeps a list that never applies.
	if control, ok := nested(dataControls, "web_user_interaction"); ok {
		at := path.Root("data_controls").AtName("web_user_interaction")
		attrs := control.Attributes()
		action, known := knownString(attrs["action"])
		selectors, selectorsKnown := listLength(attrs["selectors"])
		switch {
		case known && action == "enable" && selectorsKnown && selectors == 0:
			diags.AddAttributeError(at.AtName("selectors"), "Missing selectors",
				"data_controls.web_user_interaction is enabled but names no selectors, so it "+
					"removes nothing.")
		case known && action == "disable" && selectorsKnown && selectors > 0:
			diags.AddAttributeError(at.AtName("selectors"), "Unused selectors",
				"data_controls.web_user_interaction names selectors while action = \"disable\".")
		}
	}
}

// before is the direction's pre-action block, which carries the prompt.
func validateFileDirection(fileProtection basetypes.ObjectValue, direction, before string, diags *diag.Diagnostics) {
	side, ok := nested(fileProtection, direction)
	if !ok {
		return
	}
	at := path.Root("data_controls").AtName("file_protection").AtName(direction)
	attrs := side.Attributes()
	full := "file_protection." + direction

	action, known := knownString(attrs["action"])

	// cloud_storage_provider names where a saved file goes, so it only exists on
	// the download side and only for the action that saves one.
	if _, hasProvider := attrs["cloud_storage_provider"]; hasProvider && known {
		switch {
		case action == "saveToOrganizationStorage" && isNullFor(attrs["cloud_storage_provider"]):
			diags.AddAttributeError(at.AtName("cloud_storage_provider"), "Missing storage provider",
				"data_controls."+full+" saves to organization storage but names no "+
					"cloud_storage_provider, so there is nowhere to save to.")
		case action != "saveToOrganizationStorage" && isSet(attrs["cloud_storage_provider"]):
			diags.AddAttributeError(at.AtName("cloud_storage_provider"), "Unused storage provider",
				"data_controls."+full+".cloud_storage_provider applies only when action = "+
					"\"saveToOrganizationStorage\"; it is "+strconv.Quote(action)+".")
		}
	}

	validateFileFilters(side, at, "data_controls."+full, diags)

	prompt := basetypes.ObjectValue{}
	hasPrompt := false
	if beforeBlock, ok := nested(side, before); ok {
		rejectNonePrompt(beforeBlock, at.AtName(before), "data_controls."+full+"."+before, diags)
		prompt, hasPrompt = nested(beforeBlock, "user_prompt")
	}

	promptActive := false
	if hasPrompt {
		if mode, modeKnown := knownString(prompt.Attributes()["mode"]); modeKnown && mode != "none" {
			promptActive = true
		}
		promptAttrs := prompt.Attributes()
		promptAt := at.AtName(before).AtName("user_prompt")
		if !isAbsent(promptAttrs["duration_minutes"]) {
			if mode, modeKnown := knownString(promptAttrs["mode"]); modeKnown {
				if mode != "none" && mode != "adminApproval" {
					diags.AddAttributeError(promptAt.AtName("duration_minutes"), "Unused prompt duration",
						"data_controls."+full+"."+before+".user_prompt.duration_minutes is the window "+
							"an approval lasts, so it applies only when mode = \"adminApproval\".")
				}
			}
		}
	}

	if !known {
		return
	}
	if action == "block" && promptActive {
		diags.AddAttributeError(at.AtName(before).AtName("user_prompt"), "Prompt on a blocked transfer",
			"data_controls."+full+"."+before+".user_prompt asks before the transfer, but action = "+
				"\"block\" stops it outright.")
	}
	// The dialog is shown when a transfer is stopped, or alongside a prompt.
	if isSet(attrs["custom_dialog_text"]) && action != "block" && !promptActive {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Unused dialog text",
			"data_controls."+full+".custom_dialog_text is shown when a transfer is blocked or "+
				"prompted, but action = "+strconv.Quote(action)+" and no prompt is configured.")
	}
}

// --- values the API normalizes -----------------------------------------------

// Each check rejects a value the API accepts but stores differently, so the
// apply would fail with "Provider produced inconsistent result after apply".
// The message names the value to write instead. Measured on staging.

func storedAsUnset(at path.Path, what, remove string, diags *diag.Diagnostics) {
	diags.AddAttributeError(at, "Value stored as unset",
		"The API stores "+what+" as unset, so it would not match this configuration after apply. "+
			"Remove "+remove+" to get the same result.")
}

func storedAs(at path.Path, what, use string, diags *diag.Diagnostics) {
	diags.AddAttributeError(at, "Value stored differently",
		"The API stores "+what+" as "+use+", so it would not match this configuration after apply. "+
			"Write "+use+" instead.")
}

func rejectNonePrompt(control basetypes.ObjectValue, at path.Path, full string, diags *diag.Diagnostics) {
	prompt, ok := nested(control, "user_prompt")
	if !ok {
		return
	}
	if mode, known := knownString(prompt.Attributes()["mode"]); known && mode == "none" {
		storedAsUnset(at.AtName("user_prompt").AtName("mode"), full+".user_prompt with mode = \"none\"",
			full+".user_prompt", diags)
	}
}

// The API lowercases a URL and strips a leading www. from its host.
func validateURLs(v attr.Value, at path.Path, diags *diag.Diagnostics) {
	urls, ok := knownStrings(v)
	if !ok {
		return
	}
	for _, raw := range urls {
		normalized := strings.ToLower(strings.TrimSpace(raw))
		if scheme, rest, found := strings.Cut(normalized, "://"); found {
			normalized = scheme + "://" + strings.TrimPrefix(rest, "www.")
		}
		if normalized != raw {
			storedAs(at, strconv.Quote(raw), strconv.Quote(normalized), diags)
		}
	}
}

// Matched against customExtensions by the API, which moves a match into
// predefinedTypes. From the FileTypeFilter enum in apispec.yml.
var predefinedFileTypes = []string{
	"documents", "multimedia", "webPages", "sourceCode", "archives", "word",
	"excel", "powerpoint", "other", "video", "audio", "image",
}

var fileSizeUnits = []string{"B", "KB", "MB", "GB"}

func validateFileFilters(side basetypes.ObjectValue, at path.Path, full string, diags *diag.Diagnostics) {
	if filter, ok := nested(side, "file_sha256filter"); ok {
		hashes, known := knownStrings(filter.Attributes()["hashes"])
		for _, h := range hashes {
			if known && h != strings.ToLower(h) {
				storedAs(at.AtName("file_sha256filter").AtName("hashes"), full+".file_sha256filter hash "+strconv.Quote(h),
					strconv.Quote(strings.ToLower(h)), diags)
			}
		}
	}

	if filter, ok := nested(side, "file_type_filter"); ok {
		extensions, known := knownStrings(filter.Attributes()["custom_extensions"])
		for _, e := range extensions {
			if known && slices.Contains(predefinedFileTypes, e) {
				diags.AddAttributeError(at.AtName("file_type_filter").AtName("custom_extensions"), "Value stored differently",
					"The API moves "+strconv.Quote(e)+" from "+full+".file_type_filter.custom_extensions to "+
						"predefined_types, so it would not match this configuration after apply. "+
						"List it in predefined_types instead.")
			}
		}
	}

	// The API converts to the largest unit that divides the value exactly.
	if limit, ok := nested(side, "file_size_limit"); ok {
		attrs := limit.Attributes()
		value, valueOK := attrs["value"].(basetypes.Int64Value)
		unit, unitKnown := knownString(attrs["unit"])
		if !valueOK || value.IsNull() || value.IsUnknown() || !unitKnown || value.ValueInt64() <= 0 {
			return
		}
		n, i := value.ValueInt64(), slices.Index(fileSizeUnits, unit)
		for i >= 0 && i < len(fileSizeUnits)-1 && n%1024 == 0 {
			n, i = n/1024, i+1
		}
		if i >= 0 && fileSizeUnits[i] != unit {
			storedAs(at.AtName("file_size_limit"),
				fmt.Sprintf("%s.file_size_limit %d %s", full, value.ValueInt64(), unit),
				fmt.Sprintf("value = %d, unit = %q", n, fileSizeUnits[i]), diags)
		}
	}
}
