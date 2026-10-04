// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_access_and_data_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// StateFromAPI takes an API response and a prior-state/planned-state, and builds a final state and writes it
func StateFromAPI(ctx context.Context, api Response, current gen.AccessAndDataRuleModel, diags *diag.Diagnostics) gen.AccessAndDataRuleModel {
	m := current

	m.Id = types.StringValue(api.Id)
	action := types.StringValue(api.Access.Action)
	addressBarLabel := types.StringValue(*api.Access.AddressBarLabel)
	authenticationDurationMinutes := types.StringValue(*api.Access.AuthenticationDurationMinutes)
	mfaRequired := types.BoolValue(*api.Access.MfaRequired)

	externalLink := gen.ExternalLinkValue{
		Label: types.StringValue(*&api.Access.CustomDialogText.ExternalLink.Label),
		Url:   types.StringValue(*&api.Access.CustomDialogText.ExternalLink.URL),
	}
	externalLinkObjectValue, d := externalLink.ToObjectValue(ctx)
	diags.Append(d...)
	customDialogText := gen.CustomDialogTextValue{
		Description:  types.StringValue(*api.Access.CustomDialogText.Description),
		Title:        types.StringValue(*&api.Access.CustomDialogText.Title),
		ExternalLink: externalLinkObjectValue,
	}
	customDialogTextObjectValue, d := customDialogText.ToObjectValue(ctx)
	diags.Append(d...)

	customLabel := gen.CustomLabelValue{
		Color: types.StringValue(api.Access.CustomLabel.Color),
		Icon:  types.StringValue(api.Access.CustomLabel.Icon),
		Name:  types.StringValue(*api.Access.CustomLabel.Name),
	}
	customLabelObjectValue, d := customLabel.ToObjectValue(ctx)
	diags.Append(d...)
	enforceRedirect := gen.EnforceRedirectValue{
		Url:          types.StringValue(api.Access.EnforceRedirect.URL),
		AutoRedirect: types.BoolValue(*api.Access.EnforceRedirect.AutoRedirect),
	}
	enforceRedirectObjectValue, d := enforceRedirect.ToObjectValue(ctx)
	diags.Append(d...)
	enforceRedirectDialogTextExternalLink := gen.ExternalLink_Value{
		Label: types.StringValue(*&api.Access.EnforceRedirectDialogText.ExternalLink.Label),
		Url:   types.StringValue(*&api.Access.EnforceRedirectDialogText.ExternalLink.URL),
	}
	enforceRedirectDialogTextExternalLinkObjectValue, d := enforceRedirectDialogTextExternalLink.ToObjectValue(ctx)
	diags.Append(d...)

	enforceRedirectDialogText := gen.EnforceRedirectDialogTextValue{
		Description:   types.StringValue(*api.Access.EnforceRedirectDialogText.Description),
		Title:         types.StringValue(*&api.Access.EnforceRedirectDialogText.Title),
		ExternalLink_: enforceRedirectDialogTextExternalLinkObjectValue,
	}
	enforceRedirectDialogTextObjectValue, d := enforceRedirectDialogText.ToObjectValue(ctx)
	diags.Append(d...)

	openInPrismaBrowserCustomDialogTextExternalLink := gen.ExternalLink__Value{
		Label: types.StringValue(api.Access.OpenInPrismaBrowser.CustomDialogText.ExternalLink.Label),
		Url:   types.StringValue(api.Access.OpenInPrismaBrowser.CustomDialogText.ExternalLink.URL),
	}
	openInPrismaBrowserCustomDialogTextExternalLinkObjectValue, d := openInPrismaBrowserCustomDialogTextExternalLink.ToObjectValue(ctx)
	diags.Append(d...)

	customDialogText_ := gen.CustomDialogText_Value{
		Description:    types.StringValue(*api.Access.OpenInPrismaBrowser.CustomDialogText.Description),
		ExternalLink__: openInPrismaBrowserCustomDialogTextExternalLinkObjectValue,
		Title:          types.StringValue(*&api.Access.OpenInPrismaBrowser.CustomDialogText.Title),
	}
	customDialogText_ObjectValue, d := customDialogText_.ToObjectValue(ctx)
	diags.Append(d...)
	openInPrismaBrowser := gen.OpenInPrismaBrowserValue{
		AutoRedirectToPrismaBrowser: types.BoolValue(*api.Access.OpenInPrismaBrowser.AutoRedirectToPrismaBrowser),
		RedirectToPrismaBrowser:     types.BoolValue(*api.Access.OpenInPrismaBrowser.RedirectToPrismaBrowser),
		CustomDialogText_:           customDialogText_ObjectValue,
	}
	openInPrismaBrowserObjectValue, d := openInPrismaBrowser.ToObjectValue(ctx)
	diags.Append(d...)

	userPrompt := gen.UserPromptValue{
		DurationMinutes: types.StringValue(*api.Access.UserPrompt.DurationMinutes),
		Mode:            types.StringValue(*&api.Access.UserPrompt.Mode),
	}
	userPromptObjectValue, d := userPrompt.ToObjectValue(ctx)
	diags.Append(d...)

	webpageFrame := gen.WebpageFrameValue{
		Color: types.StringValue(api.Access.WebpageFrame.Color),
		Text:  types.StringPointerValue(api.Access.WebpageFrame.Text),
	}
	webpageFrameObjectValue, d := webpageFrame.ToObjectValue(ctx)
	diags.Append(d...)

	accessValues := gen.AccessValue{
		Action:                        action,
		AddressBarLabel:               addressBarLabel,
		AuthenticationDurationMinutes: authenticationDurationMinutes,
		CustomDialogText:              customDialogTextObjectValue,
		CustomLabel:                   customLabelObjectValue,
		EnforceRedirect:               enforceRedirectObjectValue,
		EnforceRedirectDialogText:     enforceRedirectDialogTextObjectValue,
		MfaRequired:                   mfaRequired,
		OpenInPrismaBrowser:           openInPrismaBrowserObjectValue,
		UserPrompt:                    userPromptObjectValue,
		WebpageFrame:                  webpageFrameObjectValue,
	}
	access := accessValues
	diags.Append(d...)
	m.Access = access

	/*
			type AccessAndDataRuleModel struct {
			Access              AccessValue        `tfsdk:"access"` // DONE
			Applications        ApplicationsValue  `tfsdk:"applications"`
			AuthenticationState types.String       `tfsdk:"authentication_state"`
			DataControls        DataControlsValue  `tfsdk:"data_controls"`
			Description         types.String       `tfsdk:"description"`
			Id                  types.String       `tfsdk:"id"` // DONE
			LoginControls       LoginControlsValue `tfsdk:"login_controls"`
			Mode                types.String       `tfsdk:"mode"`
			Name                types.String       `tfsdk:"name"`
			Scope               ScopeValue         `tfsdk:"scope"`
			Tracking            TrackingValue      `tfsdk:"tracking"`
		}
	*/
	return m
}

// DataSourceStateFromAPI builds the data source's state. Separate from the
// resource's because the generated model is a different type, and there is
// nothing to fold into.
//
// TODO: mirror the resource's StateFromAPI in this package's types.
func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) dsgen.AccessAndDataRuleModel {
	return dsgen.AccessAndDataRuleModel{
		Id: types.StringValue(api.Id),
	}
}
