// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// BodyFromPlan converts the planned rule into the request payload. The plan is
// read rather than the config because it carries schema defaults and
// plan-modifier results.
//
// Most of this is reflection, the mirror of state.go. Three things cannot be:
// scope (the shared types carry no tfsdk tags), saas urls (strings in the
// schema, objects on the wire) and applyOn (derived, not configured).
func BodyFromPlan(ctx context.Context, plan gen.AccessAndDataRuleModel, diags *diag.Diagnostics) Body {
	body := Body{
		// Required by the schema, so these are always known.
		Name: plan.Name.ValueString(),
		Mode: plan.Mode.ValueString(),
		// core.Optional* omits an unknown rather than sending null.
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

	// dlpProfile is tfsdk:"-", so reflection leaves it nil and never sends the
	// read-only expansion back.
	setFileProtectionApplyOn(body.FileProtection)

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

// urlsToBody wraps the schema's plain url strings into the objects the API
// takes. strictMode is always true so the server stores the url verbatim;
// with false it normalises, and state would never match the configuration.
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

// setFileProtectionApplyOn fills in the applyOn the practitioner never sees.
// Omitting it is not neutral: ogen applies the spec default "any", which the
// API then rejects alongside filters. This is the derivation the service uses
// to rebuild the value on read.
func setFileProtectionApplyOn(protection *FileProtectionControl) {
	if protection == nil {
		return
	}

	specific := "specific"

	if download := protection.FileDownload; download != nil {
		if download.FileTypeFilter != nil || download.FileSizeLimit != nil || download.FileSha256Filter != nil {
			download.ApplyOn = &specific
		}
	}

	if upload := protection.FileUpload; upload != nil {
		if upload.FileTypeFilter != nil || upload.FileSizeLimit != nil || upload.FileSha256Filter != nil {
			upload.ApplyOn = &specific
		}
	}
}

// decodePlanned reflects a planned object back onto its wire struct, matching
// the tfsdk tags as state.go does in the other direction.
//
// UnhandledUnknownAsEmpty makes unknown mean "unconfigured": it lands as nil on
// a pointer field and is omitted, which is core.Optional* for a whole subtree.
func decodePlanned(ctx context.Context, plan basetypes.ObjectValuable, body any, diags *diag.Diagnostics) {
	obj, d := plan.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return
	}

	diags.Append(obj.As(ctx, body, basetypes.ObjectAsOptions{UnhandledUnknownAsEmpty: true})...)
}
