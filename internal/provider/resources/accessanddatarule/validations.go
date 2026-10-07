// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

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
