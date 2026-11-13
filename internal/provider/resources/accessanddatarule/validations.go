// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"strconv"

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

func (r *Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config gen.AccessAndDataRuleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	ValidateRuleAt(ctx, path.Empty(), config, &resp.Diagnostics)
}

// ValidateRuleAt runs the checks of a rule that sits at base: the root of the configuration for the
// rule resource, or an element of a container's list of rules.
func ValidateRuleAt(ctx context.Context, base path.Path, config gen.AccessAndDataRuleModel, diags *diag.Diagnostics) {
	// Server gap "Scope is echoed, not resolved": is_any together with a list is stored as one of
	// the two without an error.
	scope, d := config.Scope.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return
	}
	shared.ValidateScopeAt(ctx, base.AtName("scope"), scope, diags)

	applications, d := config.Applications.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return
	}
	applicationsPath := base.AtName("applications")
	validateTenantConditions(ctx, applicationsPath, applications, diags)
	validateApplicationSegments(ctx, applicationsPath, applications, diags)
}

// validateTenantConditions rejects an empty tenant_conditions block, which the server drops without
// an error. Server gap "Applications are echoed, not resolved: other differences"; delete with it.
func validateTenantConditions(ctx context.Context, applicationsPath path.Path, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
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
		diags.AddAttributeError(applicationsPath.AtName("tenant_conditions"), "Empty tenant conditions",
			"applications.tenant_conditions is set but names no provider. Remove the block, or "+
				"configure at least one of aws, claudeai, github, google, google_cloud_console, "+
				"microsoft365, openai or slack.")
	}
}

// --- applications -------------------------------------------------------------

// validateApplicationSegments rejects a specific block under an access mode that is not "specific".
// The server keeps the access mode and drops the block without an error, and because the dry run
// echoes applications (server gap "Applications are echoed, not resolved: omitted segments"), the
// plan cannot see the drop. Delete with that gap.
func validateApplicationSegments(ctx context.Context, applicationsPath path.Path, applications basetypes.ObjectValue, diags *diag.Diagnostics) {
	validateSaasSegment(ctx, applicationsPath, applications, diags)
	validatePrivateSegment(ctx, applicationsPath, applications, diags)
	validateNonWebSegment(ctx, applicationsPath, applications, diags)
	validateLocalDesktopSegment(ctx, applicationsPath, applications, diags)
	validateApplicationGroupsSegment(ctx, applicationsPath, applications, diags)
}

func validateSaasSegment(ctx context.Context, applicationsPath path.Path, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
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
	at := applicationsPath.AtName("saas")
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

func validatePrivateSegment(ctx context.Context, applicationsPath path.Path, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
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
	at := applicationsPath.AtName("private")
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

func validateNonWebSegment(ctx context.Context, applicationsPath path.Path, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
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
	at := applicationsPath.AtName("non_web")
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

func validateLocalDesktopSegment(ctx context.Context, applicationsPath path.Path, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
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
	at := applicationsPath.AtName("local_desktop")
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

func validateApplicationGroupsSegment(ctx context.Context, applicationsPath path.Path, applicationsObject basetypes.ObjectValue, diags *diag.Diagnostics) {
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
	at := applicationsPath.AtName("application_groups")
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
