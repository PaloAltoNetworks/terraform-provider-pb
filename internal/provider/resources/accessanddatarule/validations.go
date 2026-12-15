// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// The server's dry run judges every rule at plan time (plan.go), so nothing here repeats a server
// rule. What is left guards the two sections the dry run echoes instead of resolving, scope and
// applications, where a value the server drops without an error would otherwise only surface as a
// failed apply. Each check names the server gap whose fix deletes it.
//
// Runs offline, before Configure, so nothing here may call the API. Unknown is never a violation.

// Not tied to a server gap: runs in terraform validate and when the dry run is skipped. Safe only under the Required applications.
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

	// Server gap "Scope is echoed, not resolved": is_any together with a list is stored as one of
	// the two without an error.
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

	validateWebpageFrameText(ctx, config.Access, &resp.Diagnostics)
	validateOpenInPrismaBrowser(ctx, config.Access, &resp.Diagnostics)
}

// validateOpenInPrismaBrowser rejects settings that have no effect once redirect_to_prisma_browser is
// false. The API rejects auto_redirect_to_prisma_browser = true there but accepts the rest and drops the
// whole block. TW-61028: the API should reject them all.
func validateOpenInPrismaBrowser(ctx context.Context, access gen.AccessValue, diags *diag.Diagnostics) {
	if access.IsNull() || access.IsUnknown() || access.OpenInPrismaBrowser.IsNull() || access.OpenInPrismaBrowser.IsUnknown() {
		return
	}
	open, d := gen.NewOpenInPrismaBrowserValue(gen.OpenInPrismaBrowserValue{}.AttributeTypes(ctx), access.OpenInPrismaBrowser.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	redirect := open.RedirectToPrismaBrowser
	if redirect.IsNull() || redirect.IsUnknown() || redirect.ValueBool() {
		return
	}
	at := path.Root("access").AtName("open_in_prisma_browser")
	if !open.AutoRedirectToPrismaBrowser.IsNull() {
		diags.AddAttributeError(at.AtName("auto_redirect_to_prisma_browser"), "Setting with no effect",
			"access.open_in_prisma_browser.auto_redirect_to_prisma_browser has no effect while redirect_to_prisma_browser "+
				"is false, and the server does not store it. Remove it, or set redirect_to_prisma_browser = true.")
	}
	if !open.CustomDialogText_.IsNull() {
		diags.AddAttributeError(at.AtName("custom_dialog_text"), "Setting with no effect",
			"access.open_in_prisma_browser.custom_dialog_text has no effect while redirect_to_prisma_browser "+
				"is false, and the server does not store it. Remove it, or set redirect_to_prisma_browser = true.")
	}
}

// validateWebpageFrameText rejects text = "", which the API accepts and leaves out of the GET, so it
// could never apply. TW-61037: the API should reject "".
func validateWebpageFrameText(ctx context.Context, access gen.AccessValue, diags *diag.Diagnostics) {
	if access.IsNull() || access.IsUnknown() || access.WebpageFrame.IsNull() || access.WebpageFrame.IsUnknown() {
		return
	}
	frame, d := gen.NewWebpageFrameValue(gen.WebpageFrameValue{}.AttributeTypes(ctx), access.WebpageFrame.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	if !frame.Text.IsNull() && !frame.Text.IsUnknown() && frame.Text.ValueString() == "" {
		diags.AddAttributeError(path.Root("access").AtName("webpage_frame").AtName("text"), "Empty webpage frame text",
			"access.webpage_frame.text is \"\", which the server does not store. Remove text to show no text on the frame.")
	}
}

// validateTenantConditions rejects an empty tenant_conditions block, which the server drops without
// an error. Server gap "Applications are echoed, not resolved: other differences"; delete with it.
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

	noApps := tenantConditions.Apps.IsNull() || (!tenantConditions.Apps.IsUnknown() && len(tenantConditions.Apps.Elements()) == 0)
	if tenantConditions.Aws.IsNull() &&
		tenantConditions.Claudeai.IsNull() &&
		tenantConditions.Github.IsNull() &&
		tenantConditions.Google.IsNull() &&
		tenantConditions.GoogleCloudConsole.IsNull() &&
		tenantConditions.Microsoft365.IsNull() &&
		tenantConditions.Openai.IsNull() &&
		tenantConditions.Slack.IsNull() &&
		noApps {
		diags.AddAttributeError(path.Root("applications").AtName("tenant_conditions"), "Empty tenant conditions",
			"applications.tenant_conditions is set but names no provider. Remove the block, or "+
				"configure at least one of apps, aws, claudeai, github, google, google_cloud_console, "+
				"microsoft365, openai or slack.")
	}
}

// --- applications -------------------------------------------------------------

// validateApplicationSegments rejects a specific block under an access mode that is not "specific".
// The server keeps the access mode and drops the block without an error, and because the dry run
// echoes applications (server gap "Applications are echoed, not resolved: omitted segments"), the
// plan cannot see the drop. Delete with that gap.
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
	if accessMode.IsNull() || accessMode.IsUnknown() {
		return
	}

	if accessMode.ValueString() != "specific" && !specific.IsNull() && !specific.IsUnknown() {
		diags.AddAttributeError(at, "Unused application selection",
			"applications.non_web names specific applications but sets access_mode = "+
				strconv.Quote(accessMode.ValueString())+", which ignores them.\n\nSet access_mode = \"specific\" to "+
				"apply to the named applications, or remove the specific block.")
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

	if accessMode.ValueString() != "specific" && !specific.IsNull() && !specific.IsUnknown() {
		diags.AddAttributeError(at, "Unused application selection",
			"applications.application_groups names specific applications but sets access_mode = "+
				strconv.Quote(accessMode.ValueString())+", which ignores them.\n\nSet access_mode = \"specific\" to "+
				"apply to the named applications, or remove the specific block.")
	}
}
