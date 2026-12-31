// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

// The plan, not the config: it carries schema defaults and plan-modifier
// results. Reflection handles all but three — scope (shared types carry no
// tfsdk tags), saas urls (strings here, objects on the wire) and applyOn.
func BodyFromPlan(ctx context.Context, plan gen.AccessAndDataRuleModel, diags *diag.Diagnostics) Body {
	body := Body{

		Name: plan.Name.ValueString(),
		Mode: plan.Mode.ValueString(),

		Description:         core.OptionalString(plan.Description),
		AuthenticationState: core.OptionalString(plan.AuthenticationState),
	}

	scope, d := plan.Scope.ToObjectValue(ctx)
	diags.Append(d...)
	if diags.HasError() {
		return body
	}
	body.Scope = shared.ScopeToBody(ctx, scope, diags)

	body.Applications = applicationsBody(ctx, plan.Applications, diags)
	body.Access = accessBody(ctx, plan.Access, diags)
	body.DataControls = dataControlsBody(ctx, plan.DataControls, diags)
	body.LoginControls = loginControlsBody(ctx, plan.LoginControls, diags)
	body.Tracking = trackingBody(ctx, plan.Tracking, diags)
	body.Dlp = dlpBody(ctx, plan.Dlp, diags)

	return body
}

func accessBody(ctx context.Context, plan gen.AccessValue, diags *diag.Diagnostics) Access {
	var body Access
	decodePlanned(ctx, plan, &body, diags)
	return body
}

func trackingBody(ctx context.Context, plan gen.TrackingValue, diags *diag.Diagnostics) Tracking {
	var body Tracking
	decodePlanned(ctx, plan, &body, diags)
	return body
}

func loginControlsBody(ctx context.Context, plan gen.LoginControlsValue, diags *diag.Diagnostics) *LoginControls {
	if plan.IsNull() || plan.IsUnknown() {
		return nil
	}

	var body LoginControls
	decodePlanned(ctx, plan, &body, diags)
	return &body
}

func dataControlsBody(ctx context.Context, plan gen.DataControlsValue, diags *diag.Diagnostics) *DataControls {
	if plan.IsNull() || plan.IsUnknown() {
		return nil
	}

	var body DataControls
	decodePlanned(ctx, plan, &body, diags)
	setFileProtectionApplyOn(body.FileProtection)

	return &body
}

// profile is tfsdk:"-", so the read-only expansion is never sent back.
func dlpBody(ctx context.Context, plan gen.DlpValue, diags *diag.Diagnostics) *Dlp {
	if plan.IsNull() || plan.IsUnknown() {
		return nil
	}

	var body Dlp
	decodePlanned(ctx, plan, &body, diags)
	return &body
}

func applicationsBody(ctx context.Context, plan gen.ApplicationsValue, diags *diag.Diagnostics) ApplicationsBody {
	var body ApplicationsBody
	decodePlanned(ctx, plan, &body, diags)

	if body.Saas != nil && body.Saas.Specific != nil {
		body.Saas.Specific.Urls = urlsToBody(body.Saas.Specific.UrlPatterns)
	}
	return body
}

// strictMode is always true: with false the server normalises the url and state
// would never match the configuration.
func urlsToBody(patterns []string) []UrlInputBody {
	if patterns == nil {
		return nil
	}

	strictMode := true
	urls := make([]UrlInputBody, 0, len(patterns))
	for _, pattern := range patterns {
		urls = append(urls, UrlInputBody{URL: pattern, StrictMode: &strictMode})
	}
	return urls
}

// applyOn is not in the schema, but omitting it is not neutral: ogen applies
// the spec default "any", which the API then rejects alongside filters.
func setFileProtectionApplyOn(protection *FileProtectionControl) {
	if protection == nil {
		return
	}

	specific := "specific"

	if download := protection.FileDownload; download != nil {
		if download.FileTypeFilter != nil || download.FileSizeLimit != nil || download.FileSha256Filter != nil || download.FileMipLabelFilter != nil {
			download.ApplyOn = &specific
		}
	}

	if upload := protection.FileUpload; upload != nil {
		if upload.FileTypeFilter != nil || upload.FileSizeLimit != nil || upload.FileSha256Filter != nil || upload.FileMipLabelFilter != nil {
			upload.ApplyOn = &specific
		}
	}
}

// UnhandledUnknownAsEmpty makes unknown mean "unconfigured": nil on a pointer
// field, so the subtree is omitted.
func decodePlanned(ctx context.Context, plan basetypes.ObjectValuable, body any, diags *diag.Diagnostics) {
	obj, d := plan.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return
	}

	diags.Append(obj.As(ctx, body, basetypes.ObjectAsOptions{UnhandledUnknownAsEmpty: true})...)
}
