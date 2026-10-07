// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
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

// Configuration validation runs offline, before the provider is configured, so
// nothing here may call the API. Every rule below is one the API enforces too;
// catching it at plan time turns a failed apply into a diff that never starts.
//
// Two entry points, because the framework offers two and they suit different
// rules. ConfigValidators is declarative and reusable; ValidateConfig is for
// anything that has to read a value rather than ask whether one is present.

// ConfigValidators holds the rules expressible as "at least one of these paths
// is configured".
//
// Only one qualifies. resourcevalidator.AtLeastOneOf reports an error whenever
// every listed path is null, and it has no concept of the parent being absent —
// so it is safe only under a Required parent. applications is the one such
// parent on this resource; login_controls, data_controls, tenant_conditions and
// file_protection are all Optional, and a validator over their children would
// reject a configuration that simply leaves the block out. Those live in
// ValidateConfig, guarded on the parent.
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

// ValidateConfig reads the configuration only and never alters the plan.
func (r *Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	scope, d := config.Scope.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	shared.ValidateScope(ctx, scope, &resp.Diagnostics)

	applications, d := config.Applications.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateTenantConditions(applications, &resp.Diagnostics)
	validateApplicationSegments(applications, &resp.Diagnostics)

	loginControls, d := config.LoginControls.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateLoginControls(loginControls, &resp.Diagnostics)

	dataControls, d := config.DataControls.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateDataControls(dataControls, &resp.Diagnostics)

	access, d := config.Access.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateAccess(access, &resp.Diagnostics)

	tracking, d := config.Tracking.ToObjectValue(ctx)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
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

// loginControlNames are the controls that count towards login_controls being
// configured. All four, since the block holds nothing else.
var loginControlNames = []string{"form_login", "idp_login", "passkey_login", "social_login"}

// dataControlNames are the controls that count towards data_controls being
// configured. dlp_profile_id is deliberately absent: it names a profile rather
// than being a control, and the API does not count it either — a block holding
// only dlp_profile_id is rejected with its own message.
var dataControlNames = []string{
	"camera", "clipboard", "developer_tools_on_web_pages", "file_protection",
	"gen_aiprompt", "live_page_scanning", "malicious_file_protection", "microphone",
	"print", "read_only_webpage", "screenshot", "typing_guard",
	"web_user_interaction", "webpage_data_masking", "webpage_watermarking",
}

// tenantConditionProviders are the per-provider sections of tenant_conditions.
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
}

// validateFileTypeFilter reports a file_type_filter that names neither list. The
// filter means "apply only to these files", so an empty one would either match
// everything or nothing depending on the operator, and the API rejects it.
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

// nested returns the named child when the practitioner configured it. A null or
// unknown parent yields false, which is what keeps every caller from reporting
// on a block that is not there yet.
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

// requireOneOf reports an object that is configured but sets none of the named
// attributes. The API rejects the same shape, so reporting it here only moves
// the error earlier.
//
// An unknown attribute counts as configured and silences the check: it may yet
// resolve to a value, and rejecting it would fail a configuration that is valid.
// Attributes outside names are ignored entirely, which is how data_controls
// discounts dlp_profile_id.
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

// Every name above has to be an attribute of the object it is listed under. A
// typo would otherwise read as "not configured", and the check would pass on a
// configuration it should reject. Failing at startup beats failing silently.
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

// applicationSegments are the segments carrying an access_mode/specific pair.
// Each names its own error text so a practitioner reads the segment they wrote
// rather than a generic one.
var applicationSegments = []string{"saas", "private", "non_web", "local_desktop", "application_groups"}

// validateApplicationSegments reports the two halves of the access_mode/specific
// contract. Pairing them as RequiredTogether would be wrong: access_mode is
// always set, so that would demand specific on every segment.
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

		if name != "non_web" {
			continue
		}
		if mode == "none" && isTrue(attrs["allow_manual_connection"]) {
			diags.AddAttributeError(at.AtName("allow_manual_connection"),
				"Manual connection without non-web access",
				"applications.non_web sets allow_manual_connection = true while access_mode = \"none\", "+
					"so no non-web application is in scope to connect to.")
		}
	}
}

// --- access ---------------------------------------------------------------

// validateAccess reports the cross-field rules on the access block. Every one
// turns on the value of action, mfa_required or address_bar_label, which is why
// none of them is a path-expression validator.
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

	if browser, ok := nested(access, "open_in_prisma_browser"); ok {
		browserAttrs := browser.Attributes()
		if isTrue(browserAttrs["auto_redirect_to_prisma_browser"]) &&
			isFalse(browserAttrs["redirect_to_prisma_browser"]) {
			diags.AddAttributeError(at.AtName("open_in_prisma_browser").AtName("auto_redirect_to_prisma_browser"),
				"Automatic redirect without redirect",
				"access.open_in_prisma_browser sets auto_redirect_to_prisma_browser = true while "+
					"redirect_to_prisma_browser = false. The first automates the second; it cannot "+
					"happen on its own.")
		}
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

// logLevelOff and the rest name the levels the rules below turn on. anonymized
// is a level too, and deliberately absent from every "applicable when" list:
// the API treats it as neither on nor enhanced.
const (
	logLevelOff      = "off"
	logLevelOn       = "on"
	logLevelEnhanced = "enhanced"
)

// validateTracking reports the tracking rules, including the two that reach
// outside the block: should_log_gen_ai_prompt needs the matching data control,
// and the content-scanning pair needs a data profile and a non-block action.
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

	if isTrue(attrs["should_log_gen_ai_prompt"]) && isAbsentIn(dataControls, "gen_aiprompt") {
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

// preloginRule gathers the blocks the pre-login constraints read. They are
// already converted by the caller, so this only saves repeating the conversion.
type preloginRule struct {
	mode          basetypes.StringValue
	scope         basetypes.ObjectValue
	applications  basetypes.ObjectValue
	access        basetypes.ObjectValue
	loginControls basetypes.ObjectValue
	dataControls  basetypes.ObjectValue
	tracking      basetypes.ObjectValue
}

// preloginAccessExtras are every access attribute but action. A pre-login rule
// may set action and nothing else.
var preloginAccessExtras = []string{
	"address_bar_label", "authentication_duration_minutes", "custom_dialog_text",
	"custom_label", "enforce_redirect", "enforce_redirect_dialog_text", "mfa_required",
	"open_in_prisma_browser", "user_prompt", "webpage_frame",
}

// preloginTrackingExtras are every tracking attribute but log_level and
// session_recording. A pre-login rule may set log_level = "off" and a false
// session_recording, which is what GET reports back for one.
var preloginTrackingExtras = []string{
	"data_snippet", "evidence_storage", "evidence_type",
	"should_log_gen_ai_prompt", "should_log_query_params",
}

// validatePrelogin enforces the constraint matrix for a rule whose
// authentication_state is "unauthenticated". Such a rule applies to anonymous
// users before they sign in, so most of the model has nothing to act on: there
// is no identity to scope by, no session to log, and no signed-in context for
// the controls to inspect.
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

// scopeHasConditions reports whether scope names any concrete target. An
// all-"any" scope reads as no scope and is allowed, which is what lets a GET
// response be fed back into a pre-login configuration.
func scopeHasConditions(scope basetypes.ObjectValue) bool {
	if scope.IsNull() || scope.IsUnknown() {
		return false
	}
	for _, dimension := range scope.Attributes() {
		o, ok := dimension.(basetypes.ObjectValue)
		if !ok || o.IsNull() || o.IsUnknown() {
			continue
		}
		// Only the id lists count. is_any is a bool and fails the assertion, which
		// is what makes an all-"any" scope read as no scope.
		for _, v := range o.Attributes() {
			list, ok := v.(basetypes.ListValue)
			if !ok || list.IsNull() {
				continue
			}
			if list.IsUnknown() || len(list.Elements()) > 0 {
				return true
			}
		}
	}
	return false
}

// --- value helpers ---------------------------------------------------------
//
// Each one answers "did the practitioner write this, and what did they write".
// Unknown is never a violation: it may yet resolve to a compliant value, and
// reporting now would fail a configuration that is valid.

// isAbsent reports a value the practitioner did not write. An unknown counts as
// absent so no rule fires on it.
func isAbsent(v attr.Value) bool { return v == nil || v.IsNull() || v.IsUnknown() }

// isSet reports a value that is definitely there. Use it when the rule fires on
// presence, so an unknown — which may yet resolve to null — does not trip it.
func isSet(v attr.Value) bool { return v != nil && !v.IsNull() && !v.IsUnknown() }

// isNullFor reports a value that is definitely not there. Use it when the rule
// fires on absence, so an unknown — which may yet resolve to a value — does not
// trip it. Not the negation of isSet: an unknown is neither.
func isNullFor(v attr.Value) bool { return v == nil || v.IsNull() }

// knownString returns a string attribute's value, and false when it is missing
// or not yet known.
func knownString(v attr.Value) (string, bool) {
	s, ok := v.(basetypes.StringValue)
	if !ok || s.IsNull() || s.IsUnknown() {
		return "", false
	}
	return s.ValueString(), true
}

// isTrue reports a boolean written as true. Null and unknown are not true.
func isTrue(v attr.Value) bool {
	b, ok := v.(basetypes.BoolValue)
	return ok && !b.IsNull() && !b.IsUnknown() && b.ValueBool()
}

// isFalse reports a boolean written as false, or left out. Unknown is neither
// true nor false, so a rule reading it stays quiet.
func isFalse(v attr.Value) bool {
	b, ok := v.(basetypes.BoolValue)
	if !ok {
		return false
	}
	return b.IsNull() || (!b.IsUnknown() && !b.ValueBool())
}

// isAbsentIn reports an attribute that is definitely not configured, on an
// object that may itself be absent. Used by the rules that fire on absence, so
// an unknown object or an unknown attribute reads as "cannot tell yet" rather
// than "missing".
func isAbsentIn(obj basetypes.ObjectValue, name string) bool {
	if obj.IsNull() {
		return true
	}
	if obj.IsUnknown() {
		return false
	}
	return isNullFor(obj.Attributes()[name])
}
