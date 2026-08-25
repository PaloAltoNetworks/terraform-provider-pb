// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// The five nested trees of access_and_data_rule -- access, applications,
// data_controls, login_controls and tracking -- and every object type beneath
// them. Conventions follow the other rule resources: <shape>Plan / <shape>Body,
// <shape>ToBody (plan -> payload) and <shape>ToState (payload + response ->
// state), every field written out, API field names in json tags.
//
// A list element is the generated custom type; a single nested child is a plain
// object value. Getting those the wrong way round is what broke customization_rule.

// ------------------------------------------------------- external_link

type accessDataExternalLinkPlan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLinkBody struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLinkToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLinkBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLinkPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLinkBody{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLinkToState(sent, got *accessDataExternalLinkBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- custom_dialog_text

type accessDataCustomDialogTextPlan struct {
	Description  types.String          `tfsdk:"description"`
	ExternalLink basetypes.ObjectValue `tfsdk:"external_link"`
	Title        types.String          `tfsdk:"title"`
}

type accessDataCustomDialogTextBody struct {
	Description  *string                     `json:"description,omitempty"`
	ExternalLink *accessDataExternalLinkBody `json:"externalLink,omitempty"`
	Title        string                      `json:"title"`
}

func accessDataCustomDialogTextToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogTextBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogTextPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogTextBody{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink.IsNull() && !p.ExternalLink.IsUnknown() {
		b.ExternalLink = accessDataExternalLinkToBody(ctx, p.ExternalLink, diags)
	}
	return b
}

func accessDataCustomDialogTextToState(ctx context.Context, sent, got *accessDataCustomDialogTextBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink
	}
	var externalLinkSent *accessDataExternalLinkBody
	if sent != nil {
		externalLinkSent = sent.ExternalLink
	}
	externalLinkValue := accessDataExternalLinkToState(externalLinkSent, externalLink, gen.ExternalLinkValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- custom_label

type accessDataCustomLabelPlan struct {
	Color types.String `tfsdk:"color"`
	Icon  types.String `tfsdk:"icon"`
	Name  types.String `tfsdk:"name"`
}

type accessDataCustomLabelBody struct {
	Color string  `json:"color"`
	Icon  string  `json:"icon"`
	Name  *string `json:"name,omitempty"`
}

func accessDataCustomLabelToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomLabelBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomLabelPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomLabelBody{Color: p.Color.ValueString(), Icon: p.Icon.ValueString()}
	if !p.Name.IsNull() && !p.Name.IsUnknown() {
		v := p.Name.ValueString()
		b.Name = &v
	}
	return b
}

func accessDataCustomLabelToState(sent, got *accessDataCustomLabelBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	name := b.Name
	if name == nil && sent != nil {
		name = sent.Name
	}
	nameValue := types.StringNull()
	if name != nil {
		nameValue = types.StringValue(*name)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"color": types.StringValue(b.Color),
		"icon":  types.StringValue(b.Icon),
		"name":  nameValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------- enforce_redirect

type accessDataEnforceRedirectPlan struct {
	AutoRedirect types.Bool   `tfsdk:"auto_redirect"`
	Url          types.String `tfsdk:"url"`
}

type accessDataEnforceRedirectBody struct {
	AutoRedirect *bool  `json:"autoRedirect,omitempty"`
	Url          string `json:"url"`
}

func accessDataEnforceRedirectToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataEnforceRedirectBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataEnforceRedirectPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataEnforceRedirectBody{Url: p.Url.ValueString()}
	if !p.AutoRedirect.IsNull() && !p.AutoRedirect.IsUnknown() {
		v := p.AutoRedirect.ValueBool()
		b.AutoRedirect = &v
	}
	return b
}

func accessDataEnforceRedirectToState(sent, got *accessDataEnforceRedirectBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	autoRedirect := b.AutoRedirect
	if autoRedirect == nil && sent != nil {
		autoRedirect = sent.AutoRedirect
	}
	autoRedirectValue := types.BoolNull()
	if autoRedirect != nil {
		autoRedirectValue = types.BoolValue(*autoRedirect)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"auto_redirect": autoRedirectValue,
		"url":           types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------ external_link_

type accessDataExternalLink_Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink_Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink_Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink_ToState(sent, got *accessDataExternalLink_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------- enforce_redirect_dialog_text

type accessDataEnforceRedirectDialogTextPlan struct {
	Description   types.String          `tfsdk:"description"`
	ExternalLink_ basetypes.ObjectValue `tfsdk:"external_link"`
	Title         types.String          `tfsdk:"title"`
}

type accessDataEnforceRedirectDialogTextBody struct {
	Description   *string                      `json:"description,omitempty"`
	ExternalLink_ *accessDataExternalLink_Body `json:"externalLink,omitempty"`
	Title         string                       `json:"title"`
}

func accessDataEnforceRedirectDialogTextToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataEnforceRedirectDialogTextBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataEnforceRedirectDialogTextPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataEnforceRedirectDialogTextBody{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink_.IsNull() && !p.ExternalLink_.IsUnknown() {
		b.ExternalLink_ = accessDataExternalLink_ToBody(ctx, p.ExternalLink_, diags)
	}
	return b
}

func accessDataEnforceRedirectDialogTextToState(ctx context.Context, sent, got *accessDataEnforceRedirectDialogTextBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink_
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink_
	}
	var externalLinkSent *accessDataExternalLink_Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink_
	}
	externalLinkValue := accessDataExternalLink_ToState(externalLinkSent, externalLink, gen.ExternalLink_Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- external_link__

type accessDataExternalLink__Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink__Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink__ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink__Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink__Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink__Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink__ToState(sent, got *accessDataExternalLink__Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------- custom_dialog_text_

type accessDataCustomDialogText_Plan struct {
	Description    types.String          `tfsdk:"description"`
	ExternalLink__ basetypes.ObjectValue `tfsdk:"external_link"`
	Title          types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText_Body struct {
	Description    *string                       `json:"description,omitempty"`
	ExternalLink__ *accessDataExternalLink__Body `json:"externalLink,omitempty"`
	Title          string                        `json:"title"`
}

func accessDataCustomDialogText_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText_Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink__.IsNull() && !p.ExternalLink__.IsUnknown() {
		b.ExternalLink__ = accessDataExternalLink__ToBody(ctx, p.ExternalLink__, diags)
	}
	return b
}

func accessDataCustomDialogText_ToState(ctx context.Context, sent, got *accessDataCustomDialogText_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink__
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink__
	}
	var externalLinkSent *accessDataExternalLink__Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink__
	}
	externalLinkValue := accessDataExternalLink__ToState(externalLinkSent, externalLink, gen.ExternalLink__Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------- open_in_prisma_browser

type accessDataOpenInPrismaBrowserPlan struct {
	AutoRedirectToPrismaBrowser types.Bool            `tfsdk:"auto_redirect_to_prisma_browser"`
	CustomDialogText_           basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	RedirectToPrismaBrowser     types.Bool            `tfsdk:"redirect_to_prisma_browser"`
}

type accessDataOpenInPrismaBrowserBody struct {
	AutoRedirectToPrismaBrowser *bool                            `json:"autoRedirectToPrismaBrowser,omitempty"`
	CustomDialogText_           *accessDataCustomDialogText_Body `json:"customDialogText,omitempty"`
	RedirectToPrismaBrowser     bool                             `json:"redirectToPrismaBrowser"`
}

func accessDataOpenInPrismaBrowserToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataOpenInPrismaBrowserBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataOpenInPrismaBrowserPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataOpenInPrismaBrowserBody{RedirectToPrismaBrowser: p.RedirectToPrismaBrowser.ValueBool()}
	if !p.AutoRedirectToPrismaBrowser.IsNull() && !p.AutoRedirectToPrismaBrowser.IsUnknown() {
		v := p.AutoRedirectToPrismaBrowser.ValueBool()
		b.AutoRedirectToPrismaBrowser = &v
	}
	if !p.CustomDialogText_.IsNull() && !p.CustomDialogText_.IsUnknown() {
		b.CustomDialogText_ = accessDataCustomDialogText_ToBody(ctx, p.CustomDialogText_, diags)
	}
	return b
}

func accessDataOpenInPrismaBrowserToState(ctx context.Context, sent, got *accessDataOpenInPrismaBrowserBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	autoRedirectToPrismaBrowser := b.AutoRedirectToPrismaBrowser
	if autoRedirectToPrismaBrowser == nil && sent != nil {
		autoRedirectToPrismaBrowser = sent.AutoRedirectToPrismaBrowser
	}
	autoRedirectToPrismaBrowserValue := types.BoolNull()
	if autoRedirectToPrismaBrowser != nil {
		autoRedirectToPrismaBrowserValue = types.BoolValue(*autoRedirectToPrismaBrowser)
	}
	customDialogText := b.CustomDialogText_
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText_
	}
	var customDialogTextSent *accessDataCustomDialogText_Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText_
	}
	customDialogTextValue := accessDataCustomDialogText_ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText_Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"auto_redirect_to_prisma_browser": autoRedirectToPrismaBrowserValue,
		"custom_dialog_text":              customDialogTextValue,
		"redirect_to_prisma_browser":      types.BoolValue(b.RedirectToPrismaBrowser),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------- user_prompt

type accessDataUserPromptPlan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPromptBody struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            *string `json:"mode,omitempty"`
}

func accessDataUserPromptToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPromptBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPromptPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPromptBody{}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	if !p.Mode.IsNull() && !p.Mode.IsUnknown() {
		v := p.Mode.ValueString()
		b.Mode = &v
	}
	return b
}

func accessDataUserPromptToState(sent, got *accessDataUserPromptBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}
	mode := b.Mode
	if mode == nil && sent != nil {
		mode = sent.Mode
	}
	modeValue := types.StringNull()
	if mode != nil {
		modeValue = types.StringValue(*mode)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             modeValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- webpage_frame

type accessDataWebpageFramePlan struct {
	Color types.String `tfsdk:"color"`
	Text  types.String `tfsdk:"text"`
}

type accessDataWebpageFrameBody struct {
	Color string  `json:"color"`
	Text  *string `json:"text,omitempty"`
}

func accessDataWebpageFrameToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataWebpageFrameBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataWebpageFramePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataWebpageFrameBody{Color: p.Color.ValueString()}
	if !p.Text.IsNull() && !p.Text.IsUnknown() {
		v := p.Text.ValueString()
		b.Text = &v
	}
	return b
}

func accessDataWebpageFrameToState(sent, got *accessDataWebpageFrameBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	text := b.Text
	if text == nil && sent != nil {
		text = sent.Text
	}
	textValue := types.StringNull()
	if text != nil {
		textValue = types.StringValue(*text)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"color": types.StringValue(b.Color),
		"text":  textValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- access

type accessDataAccessPlan struct {
	Action                        types.String          `tfsdk:"action"`
	AddressBarLabel               types.String          `tfsdk:"address_bar_label"`
	AuthenticationDurationMinutes types.String          `tfsdk:"authentication_duration_minutes"`
	CustomDialogText              basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	CustomLabel                   basetypes.ObjectValue `tfsdk:"custom_label"`
	EnforceRedirect               basetypes.ObjectValue `tfsdk:"enforce_redirect"`
	EnforceRedirectDialogText     basetypes.ObjectValue `tfsdk:"enforce_redirect_dialog_text"`
	MfaRequired                   types.Bool            `tfsdk:"mfa_required"`
	OpenInPrismaBrowser           basetypes.ObjectValue `tfsdk:"open_in_prisma_browser"`
	UserPrompt                    basetypes.ObjectValue `tfsdk:"user_prompt"`
	WebpageFrame                  basetypes.ObjectValue `tfsdk:"webpage_frame"`
}

type accessDataAccessBody struct {
	Action                        string                                   `json:"action"`
	AddressBarLabel               *string                                  `json:"addressBarLabel,omitempty"`
	AuthenticationDurationMinutes *string                                  `json:"authenticationDurationMinutes,omitempty"`
	CustomDialogText              *accessDataCustomDialogTextBody          `json:"customDialogText,omitempty"`
	CustomLabel                   *accessDataCustomLabelBody               `json:"customLabel,omitempty"`
	EnforceRedirect               *accessDataEnforceRedirectBody           `json:"enforceRedirect,omitempty"`
	EnforceRedirectDialogText     *accessDataEnforceRedirectDialogTextBody `json:"enforceRedirectDialogText,omitempty"`
	MfaRequired                   *bool                                    `json:"mfaRequired,omitempty"`
	OpenInPrismaBrowser           *accessDataOpenInPrismaBrowserBody       `json:"openInPrismaBrowser,omitempty"`
	UserPrompt                    *accessDataUserPromptBody                `json:"userPrompt,omitempty"`
	WebpageFrame                  *accessDataWebpageFrameBody              `json:"webpageFrame,omitempty"`
}

func accessDataAccessToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataAccessBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataAccessPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataAccessBody{Action: p.Action.ValueString()}
	if !p.AddressBarLabel.IsNull() && !p.AddressBarLabel.IsUnknown() {
		v := p.AddressBarLabel.ValueString()
		b.AddressBarLabel = &v
	}
	if !p.AuthenticationDurationMinutes.IsNull() && !p.AuthenticationDurationMinutes.IsUnknown() {
		v := p.AuthenticationDurationMinutes.ValueString()
		b.AuthenticationDurationMinutes = &v
	}
	if !p.CustomDialogText.IsNull() && !p.CustomDialogText.IsUnknown() {
		b.CustomDialogText = accessDataCustomDialogTextToBody(ctx, p.CustomDialogText, diags)
	}
	if !p.CustomLabel.IsNull() && !p.CustomLabel.IsUnknown() {
		b.CustomLabel = accessDataCustomLabelToBody(ctx, p.CustomLabel, diags)
	}
	if !p.EnforceRedirect.IsNull() && !p.EnforceRedirect.IsUnknown() {
		b.EnforceRedirect = accessDataEnforceRedirectToBody(ctx, p.EnforceRedirect, diags)
	}
	if !p.EnforceRedirectDialogText.IsNull() && !p.EnforceRedirectDialogText.IsUnknown() {
		b.EnforceRedirectDialogText = accessDataEnforceRedirectDialogTextToBody(ctx, p.EnforceRedirectDialogText, diags)
	}
	if !p.MfaRequired.IsNull() && !p.MfaRequired.IsUnknown() {
		v := p.MfaRequired.ValueBool()
		b.MfaRequired = &v
	}
	if !p.OpenInPrismaBrowser.IsNull() && !p.OpenInPrismaBrowser.IsUnknown() {
		b.OpenInPrismaBrowser = accessDataOpenInPrismaBrowserToBody(ctx, p.OpenInPrismaBrowser, diags)
	}
	if !p.UserPrompt.IsNull() && !p.UserPrompt.IsUnknown() {
		b.UserPrompt = accessDataUserPromptToBody(ctx, p.UserPrompt, diags)
	}
	if !p.WebpageFrame.IsNull() && !p.WebpageFrame.IsUnknown() {
		b.WebpageFrame = accessDataWebpageFrameToBody(ctx, p.WebpageFrame, diags)
	}
	return b
}

func accessDataAccessToState(ctx context.Context, sent, got *accessDataAccessBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	addressBarLabel := b.AddressBarLabel
	if addressBarLabel == nil && sent != nil {
		addressBarLabel = sent.AddressBarLabel
	}
	addressBarLabelValue := types.StringNull()
	if addressBarLabel != nil {
		addressBarLabelValue = types.StringValue(*addressBarLabel)
	}
	authenticationDurationMinutes := b.AuthenticationDurationMinutes
	if authenticationDurationMinutes == nil && sent != nil {
		authenticationDurationMinutes = sent.AuthenticationDurationMinutes
	}
	authenticationDurationMinutesValue := types.StringNull()
	if authenticationDurationMinutes != nil {
		authenticationDurationMinutesValue = types.StringValue(*authenticationDurationMinutes)
	}
	customDialogText := b.CustomDialogText
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText
	}
	var customDialogTextSent *accessDataCustomDialogTextBody
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText
	}
	customDialogTextValue := accessDataCustomDialogTextToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogTextValue{}.AttributeTypes(ctx), diags)
	customLabel := b.CustomLabel
	if customLabel == nil && sent != nil {
		customLabel = sent.CustomLabel
	}
	var customLabelSent *accessDataCustomLabelBody
	if sent != nil {
		customLabelSent = sent.CustomLabel
	}
	customLabelValue := accessDataCustomLabelToState(customLabelSent, customLabel, gen.CustomLabelValue{}.AttributeTypes(ctx), diags)
	enforceRedirect := b.EnforceRedirect
	if enforceRedirect == nil && sent != nil {
		enforceRedirect = sent.EnforceRedirect
	}
	var enforceRedirectSent *accessDataEnforceRedirectBody
	if sent != nil {
		enforceRedirectSent = sent.EnforceRedirect
	}
	enforceRedirectValue := accessDataEnforceRedirectToState(enforceRedirectSent, enforceRedirect, gen.EnforceRedirectValue{}.AttributeTypes(ctx), diags)
	enforceRedirectDialogText := b.EnforceRedirectDialogText
	if enforceRedirectDialogText == nil && sent != nil {
		enforceRedirectDialogText = sent.EnforceRedirectDialogText
	}
	var enforceRedirectDialogTextSent *accessDataEnforceRedirectDialogTextBody
	if sent != nil {
		enforceRedirectDialogTextSent = sent.EnforceRedirectDialogText
	}
	enforceRedirectDialogTextValue := accessDataEnforceRedirectDialogTextToState(ctx, enforceRedirectDialogTextSent, enforceRedirectDialogText, gen.EnforceRedirectDialogTextValue{}.AttributeTypes(ctx), diags)
	mfaRequired := b.MfaRequired
	if mfaRequired == nil && sent != nil {
		mfaRequired = sent.MfaRequired
	}
	mfaRequiredValue := types.BoolNull()
	if mfaRequired != nil {
		mfaRequiredValue = types.BoolValue(*mfaRequired)
	}
	openInPrismaBrowser := b.OpenInPrismaBrowser
	if openInPrismaBrowser == nil && sent != nil {
		openInPrismaBrowser = sent.OpenInPrismaBrowser
	}
	var openInPrismaBrowserSent *accessDataOpenInPrismaBrowserBody
	if sent != nil {
		openInPrismaBrowserSent = sent.OpenInPrismaBrowser
	}
	openInPrismaBrowserValue := accessDataOpenInPrismaBrowserToState(ctx, openInPrismaBrowserSent, openInPrismaBrowser, gen.OpenInPrismaBrowserValue{}.AttributeTypes(ctx), diags)
	userPrompt := b.UserPrompt
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt
	}
	var userPromptSent *accessDataUserPromptBody
	if sent != nil {
		userPromptSent = sent.UserPrompt
	}
	userPromptValue := accessDataUserPromptToState(userPromptSent, userPrompt, gen.UserPromptValue{}.AttributeTypes(ctx), diags)
	webpageFrame := b.WebpageFrame
	if webpageFrame == nil && sent != nil {
		webpageFrame = sent.WebpageFrame
	}
	var webpageFrameSent *accessDataWebpageFrameBody
	if sent != nil {
		webpageFrameSent = sent.WebpageFrame
	}
	webpageFrameValue := accessDataWebpageFrameToState(webpageFrameSent, webpageFrame, gen.WebpageFrameValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                          types.StringValue(b.Action),
		"address_bar_label":               addressBarLabelValue,
		"authentication_duration_minutes": authenticationDurationMinutesValue,
		"custom_dialog_text":              customDialogTextValue,
		"custom_label":                    customLabelValue,
		"enforce_redirect":                enforceRedirectValue,
		"enforce_redirect_dialog_text":    enforceRedirectDialogTextValue,
		"mfa_required":                    mfaRequiredValue,
		"open_in_prisma_browser":          openInPrismaBrowserValue,
		"user_prompt":                     userPromptValue,
		"webpage_frame":                   webpageFrameValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ specific

type accessDataSpecificPlan struct {
	ApplicationGroupIds types.List `tfsdk:"application_group_ids"`
}

type accessDataSpecificBody struct {
	ApplicationGroupIds []string `json:"applicationGroupIds"`
}

func accessDataSpecificToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSpecificBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSpecificPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSpecificBody{}
	if !p.ApplicationGroupIds.IsNull() && !p.ApplicationGroupIds.IsUnknown() {
		diags.Append(p.ApplicationGroupIds.ElementsAs(ctx, &b.ApplicationGroupIds, false)...)
	}
	return b
}

func accessDataSpecificToState(sent, got *accessDataSpecificBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	applicationGroupIds := b.ApplicationGroupIds
	if applicationGroupIds == nil && sent != nil {
		applicationGroupIds = sent.ApplicationGroupIds
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"application_group_ids": stringsToState(applicationGroupIds, diags),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- application_groups

type accessDataApplicationGroupsPlan struct {
	AccessMode types.String          `tfsdk:"access_mode"`
	Specific   basetypes.ObjectValue `tfsdk:"specific"`
}

type accessDataApplicationGroupsBody struct {
	AccessMode string                  `json:"accessMode"`
	Specific   *accessDataSpecificBody `json:"specific,omitempty"`
}

func accessDataApplicationGroupsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataApplicationGroupsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataApplicationGroupsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataApplicationGroupsBody{AccessMode: p.AccessMode.ValueString()}
	if !p.Specific.IsNull() && !p.Specific.IsUnknown() {
		b.Specific = accessDataSpecificToBody(ctx, p.Specific, diags)
	}
	return b
}

func accessDataApplicationGroupsToState(ctx context.Context, sent, got *accessDataApplicationGroupsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	specific := b.Specific
	if specific == nil && sent != nil {
		specific = sent.Specific
	}
	var specificSent *accessDataSpecificBody
	if sent != nil {
		specificSent = sent.Specific
	}
	specificValue := accessDataSpecificToState(specificSent, specific, gen.SpecificValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"access_mode": types.StringValue(b.AccessMode),
		"specific":    specificValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------- external_dynamic_list_ids

type accessDataExternalDynamicListIdsPlan struct {
	Id   types.String `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
}

type accessDataExternalDynamicListIdsBody struct {
	Id   *string `json:"id,omitempty"`
	Name *string `json:"name,omitempty"`
}

func accessDataExternalDynamicListIdsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalDynamicListIdsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalDynamicListIdsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalDynamicListIdsBody{}
	if !p.Id.IsNull() && !p.Id.IsUnknown() {
		v := p.Id.ValueString()
		b.Id = &v
	}
	if !p.Name.IsNull() && !p.Name.IsUnknown() {
		v := p.Name.ValueString()
		b.Name = &v
	}
	return b
}

func accessDataExternalDynamicListIdsToState(sent, got *accessDataExternalDynamicListIdsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	id := b.Id
	if id == nil && sent != nil {
		id = sent.Id
	}
	idValue := types.StringNull()
	if id != nil {
		idValue = types.StringValue(*id)
	}
	name := b.Name
	if name == nil && sent != nil {
		name = sent.Name
	}
	nameValue := types.StringNull()
	if name != nil {
		nameValue = types.StringValue(*name)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"id":   idValue,
		"name": nameValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- specific_____

type accessDataSpecific_____Plan struct {
	ExternalDynamicListIds types.List `tfsdk:"external_dynamic_list_ids"`
}

type accessDataSpecific_____Body struct {
	ExternalDynamicListIds []accessDataExternalDynamicListIdsBody `json:"externalDynamicListIds,omitempty"`
}

func accessDataSpecific_____ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSpecific_____Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSpecific_____Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSpecific_____Body{}
	if !p.ExternalDynamicListIds.IsNull() && !p.ExternalDynamicListIds.IsUnknown() {
		var elems []gen.ExternalDynamicListIdsValue
		diags.Append(p.ExternalDynamicListIds.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := accessDataExternalDynamicListIdsToBody(ctx, obj, diags); c != nil {
				b.ExternalDynamicListIds = append(b.ExternalDynamicListIds, *c)
			}
		}
	}
	return b
}

func accessDataSpecific_____ToState(ctx context.Context, sent, got *accessDataSpecific_____Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	externalDynamicListIds := b.ExternalDynamicListIds
	if externalDynamicListIds == nil && sent != nil {
		externalDynamicListIds = sent.ExternalDynamicListIds
	}
	externalDynamicListIdsElem := gen.ExternalDynamicListIdsValue{}.Type(ctx)
	externalDynamicListIdsValue := types.ListNull(externalDynamicListIdsElem)
	if externalDynamicListIds != nil {
		elems := make([]attr.Value, 0, len(externalDynamicListIds))
		for i := range externalDynamicListIds {
			ov := accessDataExternalDynamicListIdsToState(nil, &externalDynamicListIds[i], gen.ExternalDynamicListIdsValue{}.AttributeTypes(ctx), diags)
			cv, cd := gen.NewExternalDynamicListIdsValue(gen.ExternalDynamicListIdsValue{}.AttributeTypes(ctx), ov.Attributes())
			diags.Append(cd...)
			elems = append(elems, cv)
		}
		lv, ld := types.ListValue(externalDynamicListIdsElem, elems)
		diags.Append(ld...)
		externalDynamicListIdsValue = lv
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"external_dynamic_list_ids": externalDynamicListIdsValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------- external_dynamic_lists

type accessDataExternalDynamicListsPlan struct {
	AccessMode    types.String          `tfsdk:"access_mode"`
	Specific_____ basetypes.ObjectValue `tfsdk:"specific"`
}

type accessDataExternalDynamicListsBody struct {
	AccessMode    *string                      `json:"accessMode,omitempty"`
	Specific_____ *accessDataSpecific_____Body `json:"specific,omitempty"`
}

func accessDataExternalDynamicListsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalDynamicListsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalDynamicListsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalDynamicListsBody{}
	if !p.AccessMode.IsNull() && !p.AccessMode.IsUnknown() {
		v := p.AccessMode.ValueString()
		b.AccessMode = &v
	}
	if !p.Specific_____.IsNull() && !p.Specific_____.IsUnknown() {
		b.Specific_____ = accessDataSpecific_____ToBody(ctx, p.Specific_____, diags)
	}
	return b
}

func accessDataExternalDynamicListsToState(ctx context.Context, sent, got *accessDataExternalDynamicListsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	accessMode := b.AccessMode
	if accessMode == nil && sent != nil {
		accessMode = sent.AccessMode
	}
	accessModeValue := types.StringNull()
	if accessMode != nil {
		accessModeValue = types.StringValue(*accessMode)
	}
	specific := b.Specific_____
	if specific == nil && sent != nil {
		specific = sent.Specific_____
	}
	var specificSent *accessDataSpecific_____Body
	if sent != nil {
		specificSent = sent.Specific_____
	}
	specificValue := accessDataSpecific_____ToState(ctx, specificSent, specific, gen.Specific_____Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"access_mode": accessModeValue,
		"specific":    specificValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------- specific_

type accessDataSpecific_Plan struct {
	ApplicationIds types.List `tfsdk:"application_ids"`
}

type accessDataSpecific_Body struct {
	ApplicationIds []string `json:"applicationIds"`
}

func accessDataSpecific_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSpecific_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSpecific_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSpecific_Body{}
	if !p.ApplicationIds.IsNull() && !p.ApplicationIds.IsUnknown() {
		diags.Append(p.ApplicationIds.ElementsAs(ctx, &b.ApplicationIds, false)...)
	}
	return b
}

func accessDataSpecific_ToState(sent, got *accessDataSpecific_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	applicationIds := b.ApplicationIds
	if applicationIds == nil && sent != nil {
		applicationIds = sent.ApplicationIds
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"application_ids": stringsToState(applicationIds, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- local_desktop

type accessDataLocalDesktopPlan struct {
	AccessMode types.String          `tfsdk:"access_mode"`
	Specific_  basetypes.ObjectValue `tfsdk:"specific"`
}

type accessDataLocalDesktopBody struct {
	AccessMode string                   `json:"accessMode"`
	Specific_  *accessDataSpecific_Body `json:"specific,omitempty"`
}

func accessDataLocalDesktopToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataLocalDesktopBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataLocalDesktopPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataLocalDesktopBody{AccessMode: p.AccessMode.ValueString()}
	if !p.Specific_.IsNull() && !p.Specific_.IsUnknown() {
		b.Specific_ = accessDataSpecific_ToBody(ctx, p.Specific_, diags)
	}
	return b
}

func accessDataLocalDesktopToState(ctx context.Context, sent, got *accessDataLocalDesktopBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	specific := b.Specific_
	if specific == nil && sent != nil {
		specific = sent.Specific_
	}
	var specificSent *accessDataSpecific_Body
	if sent != nil {
		specificSent = sent.Specific_
	}
	specificValue := accessDataSpecific_ToState(specificSent, specific, gen.Specific_Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"access_mode": types.StringValue(b.AccessMode),
		"specific":    specificValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- specific__

type accessDataSpecific__Plan struct {
	ApplicationIds types.List `tfsdk:"application_ids"`
}

type accessDataSpecific__Body struct {
	ApplicationIds []string `json:"applicationIds"`
}

func accessDataSpecific__ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSpecific__Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSpecific__Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSpecific__Body{}
	if !p.ApplicationIds.IsNull() && !p.ApplicationIds.IsUnknown() {
		diags.Append(p.ApplicationIds.ElementsAs(ctx, &b.ApplicationIds, false)...)
	}
	return b
}

func accessDataSpecific__ToState(sent, got *accessDataSpecific__Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	applicationIds := b.ApplicationIds
	if applicationIds == nil && sent != nil {
		applicationIds = sent.ApplicationIds
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"application_ids": stringsToState(applicationIds, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------- non_web

type accessDataNonWebPlan struct {
	AccessMode            types.String          `tfsdk:"access_mode"`
	AllowManualConnection types.Bool            `tfsdk:"allow_manual_connection"`
	Specific__            basetypes.ObjectValue `tfsdk:"specific"`
}

type accessDataNonWebBody struct {
	AccessMode            string                    `json:"accessMode"`
	AllowManualConnection *bool                     `json:"allowManualConnection,omitempty"`
	Specific__            *accessDataSpecific__Body `json:"specific,omitempty"`
}

func accessDataNonWebToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataNonWebBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataNonWebPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataNonWebBody{AccessMode: p.AccessMode.ValueString()}
	if !p.AllowManualConnection.IsNull() && !p.AllowManualConnection.IsUnknown() {
		v := p.AllowManualConnection.ValueBool()
		b.AllowManualConnection = &v
	}
	if !p.Specific__.IsNull() && !p.Specific__.IsUnknown() {
		b.Specific__ = accessDataSpecific__ToBody(ctx, p.Specific__, diags)
	}
	return b
}

func accessDataNonWebToState(ctx context.Context, sent, got *accessDataNonWebBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	allowManualConnection := b.AllowManualConnection
	if allowManualConnection == nil && sent != nil {
		allowManualConnection = sent.AllowManualConnection
	}
	allowManualConnectionValue := types.BoolNull()
	if allowManualConnection != nil {
		allowManualConnectionValue = types.BoolValue(*allowManualConnection)
	}
	specific := b.Specific__
	if specific == nil && sent != nil {
		specific = sent.Specific__
	}
	var specificSent *accessDataSpecific__Body
	if sent != nil {
		specificSent = sent.Specific__
	}
	specificValue := accessDataSpecific__ToState(specificSent, specific, gen.Specific__Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"access_mode":             types.StringValue(b.AccessMode),
		"allow_manual_connection": allowManualConnectionValue,
		"specific":                specificValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------- specific___

type accessDataSpecific___Plan struct {
	ApplicationIds types.List `tfsdk:"application_ids"`
}

type accessDataSpecific___Body struct {
	ApplicationIds []string `json:"applicationIds"`
}

func accessDataSpecific___ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSpecific___Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSpecific___Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSpecific___Body{}
	if !p.ApplicationIds.IsNull() && !p.ApplicationIds.IsUnknown() {
		diags.Append(p.ApplicationIds.ElementsAs(ctx, &b.ApplicationIds, false)...)
	}
	return b
}

func accessDataSpecific___ToState(sent, got *accessDataSpecific___Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	applicationIds := b.ApplicationIds
	if applicationIds == nil && sent != nil {
		applicationIds = sent.ApplicationIds
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"application_ids": stringsToState(applicationIds, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------- private

type accessDataPrivatePlan struct {
	AccessMode  types.String          `tfsdk:"access_mode"`
	Specific___ basetypes.ObjectValue `tfsdk:"specific"`
}

type accessDataPrivateBody struct {
	AccessMode  string                     `json:"accessMode"`
	Specific___ *accessDataSpecific___Body `json:"specific,omitempty"`
}

func accessDataPrivateToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataPrivateBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataPrivatePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataPrivateBody{AccessMode: p.AccessMode.ValueString()}
	if !p.Specific___.IsNull() && !p.Specific___.IsUnknown() {
		b.Specific___ = accessDataSpecific___ToBody(ctx, p.Specific___, diags)
	}
	return b
}

func accessDataPrivateToState(ctx context.Context, sent, got *accessDataPrivateBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	specific := b.Specific___
	if specific == nil && sent != nil {
		specific = sent.Specific___
	}
	var specificSent *accessDataSpecific___Body
	if sent != nil {
		specificSent = sent.Specific___
	}
	specificValue := accessDataSpecific___ToState(specificSent, specific, gen.Specific___Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"access_mode": types.StringValue(b.AccessMode),
		"specific":    specificValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- urls

type accessDataUrlsPlan struct {
	StrictMode types.Bool   `tfsdk:"strict_mode"`
	Url        types.String `tfsdk:"url"`
}

type accessDataUrlsBody struct {
	StrictMode *bool  `json:"strict_mode,omitempty"`
	Url        string `json:"url"`
}

// UnmarshalJSON tolerates the response shape, which is not the request shape.
//
// A rule is created with objects:
//
//	"urls": [{"url": "https://example.com", "strict_mode": true}]
//
// and read back with bare strings:
//
//	"urls": ["https://example.com"]
//
// Without this the GET after a create fails to decode, which leaves the rule
// created on the server and absent from state — an orphan the practitioner has
// to clean up by hand. strict_mode is not returned at all, so it survives only
// because ToState prefers what was sent when the response omits a field.
func (u *accessDataUrlsBody) UnmarshalJSON(data []byte) error {
	var url string
	if err := json.Unmarshal(data, &url); err == nil {
		u.Url = url
		return nil
	}
	// Aliased to avoid recursing into this method.
	type plain accessDataUrlsBody
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*u = accessDataUrlsBody(p)
	return nil
}

func accessDataUrlsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUrlsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUrlsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUrlsBody{Url: p.Url.ValueString()}
	if !p.StrictMode.IsNull() && !p.StrictMode.IsUnknown() {
		v := p.StrictMode.ValueBool()
		b.StrictMode = &v
	}
	return b
}

func accessDataUrlsToState(sent, got *accessDataUrlsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	strictMode := b.StrictMode
	if strictMode == nil && sent != nil {
		strictMode = sent.StrictMode
	}
	strictModeValue := types.BoolNull()
	if strictMode != nil {
		strictModeValue = types.BoolValue(*strictMode)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"strict_mode": strictModeValue,
		"url":         types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- specific____

type accessDataSpecific____Plan struct {
	ApplicationIds     types.List `tfsdk:"application_ids"`
	Urls               types.List `tfsdk:"urls"`
	WebClassifications types.List `tfsdk:"web_classifications"`
}

type accessDataSpecific____Body struct {
	ApplicationIds     []string             `json:"applicationIds,omitempty"`
	Urls               []accessDataUrlsBody `json:"urls,omitempty"`
	WebClassifications []string             `json:"webClassifications,omitempty"`
}

func accessDataSpecific____ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSpecific____Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSpecific____Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSpecific____Body{}
	if !p.ApplicationIds.IsNull() && !p.ApplicationIds.IsUnknown() {
		diags.Append(p.ApplicationIds.ElementsAs(ctx, &b.ApplicationIds, false)...)
	}
	if !p.Urls.IsNull() && !p.Urls.IsUnknown() {
		var elems []gen.UrlsValue
		diags.Append(p.Urls.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := accessDataUrlsToBody(ctx, obj, diags); c != nil {
				b.Urls = append(b.Urls, *c)
			}
		}
	}
	if !p.WebClassifications.IsNull() && !p.WebClassifications.IsUnknown() {
		diags.Append(p.WebClassifications.ElementsAs(ctx, &b.WebClassifications, false)...)
	}
	return b
}

func accessDataSpecific____ToState(ctx context.Context, sent, got *accessDataSpecific____Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	applicationIds := b.ApplicationIds
	if applicationIds == nil && sent != nil {
		applicationIds = sent.ApplicationIds
	}
	urls := b.Urls
	if urls == nil && sent != nil {
		urls = sent.Urls
	}
	urlsElem := gen.UrlsValue{}.Type(ctx)
	// The response returns each url as a bare string, so strict_mode is absent
	// from it entirely and has to come from what was sent. Paired on the url,
	// which is the element's identity — the response order is not guaranteed to
	// match the request. Without this, strict_mode resolves to its schema default
	// of false in the plan and to null in state, and every apply fails with
	// "inconsistent result after apply".
	sentUrls := map[string]*accessDataUrlsBody{}
	if sent != nil {
		for i := range sent.Urls {
			sentUrls[sent.Urls[i].Url] = &sent.Urls[i]
		}
	}

	urlsValue := types.ListNull(urlsElem)
	if urls != nil {
		elems := make([]attr.Value, 0, len(urls))
		for i := range urls {
			ov := accessDataUrlsToState(sentUrls[urls[i].Url], &urls[i], gen.UrlsValue{}.AttributeTypes(ctx), diags)
			cv, cd := gen.NewUrlsValue(gen.UrlsValue{}.AttributeTypes(ctx), ov.Attributes())
			diags.Append(cd...)
			elems = append(elems, cv)
		}
		lv, ld := types.ListValue(urlsElem, elems)
		diags.Append(ld...)
		urlsValue = lv
	}
	webClassifications := b.WebClassifications
	if webClassifications == nil && sent != nil {
		webClassifications = sent.WebClassifications
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"application_ids":     stringsToState(applicationIds, diags),
		"urls":                urlsValue,
		"web_classifications": stringsToState(webClassifications, diags),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- saas

type accessDataSaasPlan struct {
	AccessMode   types.String          `tfsdk:"access_mode"`
	Specific____ basetypes.ObjectValue `tfsdk:"specific"`
}

type accessDataSaasBody struct {
	AccessMode   string                      `json:"accessMode"`
	Specific____ *accessDataSpecific____Body `json:"specific,omitempty"`
}

func accessDataSaasToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSaasBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSaasPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSaasBody{AccessMode: p.AccessMode.ValueString()}
	if !p.Specific____.IsNull() && !p.Specific____.IsUnknown() {
		b.Specific____ = accessDataSpecific____ToBody(ctx, p.Specific____, diags)
	}
	return b
}

func accessDataSaasToState(ctx context.Context, sent, got *accessDataSaasBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	specific := b.Specific____
	if specific == nil && sent != nil {
		specific = sent.Specific____
	}
	var specificSent *accessDataSpecific____Body
	if sent != nil {
		specificSent = sent.Specific____
	}
	specificValue := accessDataSpecific____ToState(ctx, specificSent, specific, gen.Specific____Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"access_mode": types.StringValue(b.AccessMode),
		"specific":    specificValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- aws

type accessDataAwsPlan struct {
	AccountIds types.List `tfsdk:"account_ids"`
	Regions    types.List `tfsdk:"regions"`
}

type accessDataAwsBody struct {
	AccountIds []string `json:"accountIds,omitempty"`
	Regions    []string `json:"regions,omitempty"`
}

func accessDataAwsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataAwsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataAwsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataAwsBody{}
	if !p.AccountIds.IsNull() && !p.AccountIds.IsUnknown() {
		diags.Append(p.AccountIds.ElementsAs(ctx, &b.AccountIds, false)...)
	}
	if !p.Regions.IsNull() && !p.Regions.IsUnknown() {
		diags.Append(p.Regions.ElementsAs(ctx, &b.Regions, false)...)
	}
	return b
}

func accessDataAwsToState(sent, got *accessDataAwsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	accountIds := b.AccountIds
	if accountIds == nil && sent != nil {
		accountIds = sent.AccountIds
	}
	regions := b.Regions
	if regions == nil && sent != nil {
		regions = sent.Regions
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"account_ids": stringsToState(accountIds, diags),
		"regions":     stringsToState(regions, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ claudeai

type accessDataClaudeaiPlan struct {
	AccountIds types.List `tfsdk:"account_ids"`
	Domains    types.List `tfsdk:"domains"`
}

type accessDataClaudeaiBody struct {
	AccountIds []string `json:"accountIds,omitempty"`
	Domains    []string `json:"domains,omitempty"`
}

func accessDataClaudeaiToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataClaudeaiBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataClaudeaiPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataClaudeaiBody{}
	if !p.AccountIds.IsNull() && !p.AccountIds.IsUnknown() {
		diags.Append(p.AccountIds.ElementsAs(ctx, &b.AccountIds, false)...)
	}
	if !p.Domains.IsNull() && !p.Domains.IsUnknown() {
		diags.Append(p.Domains.ElementsAs(ctx, &b.Domains, false)...)
	}
	return b
}

func accessDataClaudeaiToState(sent, got *accessDataClaudeaiBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	accountIds := b.AccountIds
	if accountIds == nil && sent != nil {
		accountIds = sent.AccountIds
	}
	domains := b.Domains
	if domains == nil && sent != nil {
		domains = sent.Domains
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"account_ids": stringsToState(accountIds, diags),
		"domains":     stringsToState(domains, diags),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- github

type accessDataGithubPlan struct {
	AccountIds types.List `tfsdk:"account_ids"`
}

type accessDataGithubBody struct {
	AccountIds []string `json:"accountIds"`
}

func accessDataGithubToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataGithubBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataGithubPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataGithubBody{}
	if !p.AccountIds.IsNull() && !p.AccountIds.IsUnknown() {
		diags.Append(p.AccountIds.ElementsAs(ctx, &b.AccountIds, false)...)
	}
	return b
}

func accessDataGithubToState(sent, got *accessDataGithubBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	accountIds := b.AccountIds
	if accountIds == nil && sent != nil {
		accountIds = sent.AccountIds
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"account_ids": stringsToState(accountIds, diags),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- google

type accessDataGooglePlan struct {
	Domains types.List `tfsdk:"domains"`
}

type accessDataGoogleBody struct {
	Domains []string `json:"domains"`
}

func accessDataGoogleToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataGoogleBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataGooglePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataGoogleBody{}
	if !p.Domains.IsNull() && !p.Domains.IsUnknown() {
		diags.Append(p.Domains.ElementsAs(ctx, &b.Domains, false)...)
	}
	return b
}

func accessDataGoogleToState(sent, got *accessDataGoogleBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	domains := b.Domains
	if domains == nil && sent != nil {
		domains = sent.Domains
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"domains": stringsToState(domains, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------ google_cloud_console

type accessDataGoogleCloudConsolePlan struct {
	Domains types.List `tfsdk:"domains"`
}

type accessDataGoogleCloudConsoleBody struct {
	Domains []string `json:"domains"`
}

func accessDataGoogleCloudConsoleToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataGoogleCloudConsoleBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataGoogleCloudConsolePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataGoogleCloudConsoleBody{}
	if !p.Domains.IsNull() && !p.Domains.IsUnknown() {
		diags.Append(p.Domains.ElementsAs(ctx, &b.Domains, false)...)
	}
	return b
}

func accessDataGoogleCloudConsoleToState(sent, got *accessDataGoogleCloudConsoleBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	domains := b.Domains
	if domains == nil && sent != nil {
		domains = sent.Domains
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"domains": stringsToState(domains, diags),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- microsoft365

type accessDataMicrosoft365Plan struct {
	Domains       types.List `tfsdk:"domains"`
	ResourceHosts types.List `tfsdk:"resource_hosts"`
}

type accessDataMicrosoft365Body struct {
	Domains       []string `json:"domains"`
	ResourceHosts []string `json:"resourceHosts,omitempty"`
}

func accessDataMicrosoft365ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataMicrosoft365Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataMicrosoft365Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataMicrosoft365Body{}
	if !p.Domains.IsNull() && !p.Domains.IsUnknown() {
		diags.Append(p.Domains.ElementsAs(ctx, &b.Domains, false)...)
	}
	if !p.ResourceHosts.IsNull() && !p.ResourceHosts.IsUnknown() {
		diags.Append(p.ResourceHosts.ElementsAs(ctx, &b.ResourceHosts, false)...)
	}
	return b
}

func accessDataMicrosoft365ToState(sent, got *accessDataMicrosoft365Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	domains := b.Domains
	if domains == nil && sent != nil {
		domains = sent.Domains
	}
	resourceHosts := b.ResourceHosts
	if resourceHosts == nil && sent != nil {
		resourceHosts = sent.ResourceHosts
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"domains":        stringsToState(domains, diags),
		"resource_hosts": stringsToState(resourceHosts, diags),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- openai

type accessDataOpenaiPlan struct {
	AccountIds types.List `tfsdk:"account_ids"`
	Domains    types.List `tfsdk:"domains"`
}

type accessDataOpenaiBody struct {
	AccountIds []string `json:"accountIds,omitempty"`
	Domains    []string `json:"domains,omitempty"`
}

func accessDataOpenaiToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataOpenaiBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataOpenaiPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataOpenaiBody{}
	if !p.AccountIds.IsNull() && !p.AccountIds.IsUnknown() {
		diags.Append(p.AccountIds.ElementsAs(ctx, &b.AccountIds, false)...)
	}
	if !p.Domains.IsNull() && !p.Domains.IsUnknown() {
		diags.Append(p.Domains.ElementsAs(ctx, &b.Domains, false)...)
	}
	return b
}

func accessDataOpenaiToState(sent, got *accessDataOpenaiBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	accountIds := b.AccountIds
	if accountIds == nil && sent != nil {
		accountIds = sent.AccountIds
	}
	domains := b.Domains
	if domains == nil && sent != nil {
		domains = sent.Domains
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"account_ids": stringsToState(accountIds, diags),
		"domains":     stringsToState(domains, diags),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------------- slack

type accessDataSlackPlan struct {
	WorkspaceNames types.List `tfsdk:"workspace_names"`
}

type accessDataSlackBody struct {
	WorkspaceNames []string `json:"workspaceNames"`
}

func accessDataSlackToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSlackBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSlackPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSlackBody{}
	if !p.WorkspaceNames.IsNull() && !p.WorkspaceNames.IsUnknown() {
		diags.Append(p.WorkspaceNames.ElementsAs(ctx, &b.WorkspaceNames, false)...)
	}
	return b
}

func accessDataSlackToState(sent, got *accessDataSlackBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	workspaceNames := b.WorkspaceNames
	if workspaceNames == nil && sent != nil {
		workspaceNames = sent.WorkspaceNames
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"workspace_names": stringsToState(workspaceNames, diags),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------- tenant_conditions

type accessDataTenantConditionsPlan struct {
	Aws                basetypes.ObjectValue `tfsdk:"aws"`
	Claudeai           basetypes.ObjectValue `tfsdk:"claudeai"`
	Github             basetypes.ObjectValue `tfsdk:"github"`
	Google             basetypes.ObjectValue `tfsdk:"google"`
	GoogleCloudConsole basetypes.ObjectValue `tfsdk:"google_cloud_console"`
	Microsoft365       basetypes.ObjectValue `tfsdk:"microsoft365"`
	Openai             basetypes.ObjectValue `tfsdk:"openai"`
	Slack              basetypes.ObjectValue `tfsdk:"slack"`
}

type accessDataTenantConditionsBody struct {
	Aws                *accessDataAwsBody                `json:"aws,omitempty"`
	Claudeai           *accessDataClaudeaiBody           `json:"claudeai,omitempty"`
	Github             *accessDataGithubBody             `json:"github,omitempty"`
	Google             *accessDataGoogleBody             `json:"google,omitempty"`
	GoogleCloudConsole *accessDataGoogleCloudConsoleBody `json:"googleCloudConsole,omitempty"`
	Microsoft365       *accessDataMicrosoft365Body       `json:"microsoft365,omitempty"`
	Openai             *accessDataOpenaiBody             `json:"openai,omitempty"`
	Slack              *accessDataSlackBody              `json:"slack,omitempty"`
}

func accessDataTenantConditionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataTenantConditionsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataTenantConditionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataTenantConditionsBody{}
	if !p.Aws.IsNull() && !p.Aws.IsUnknown() {
		b.Aws = accessDataAwsToBody(ctx, p.Aws, diags)
	}
	if !p.Claudeai.IsNull() && !p.Claudeai.IsUnknown() {
		b.Claudeai = accessDataClaudeaiToBody(ctx, p.Claudeai, diags)
	}
	if !p.Github.IsNull() && !p.Github.IsUnknown() {
		b.Github = accessDataGithubToBody(ctx, p.Github, diags)
	}
	if !p.Google.IsNull() && !p.Google.IsUnknown() {
		b.Google = accessDataGoogleToBody(ctx, p.Google, diags)
	}
	if !p.GoogleCloudConsole.IsNull() && !p.GoogleCloudConsole.IsUnknown() {
		b.GoogleCloudConsole = accessDataGoogleCloudConsoleToBody(ctx, p.GoogleCloudConsole, diags)
	}
	if !p.Microsoft365.IsNull() && !p.Microsoft365.IsUnknown() {
		b.Microsoft365 = accessDataMicrosoft365ToBody(ctx, p.Microsoft365, diags)
	}
	if !p.Openai.IsNull() && !p.Openai.IsUnknown() {
		b.Openai = accessDataOpenaiToBody(ctx, p.Openai, diags)
	}
	if !p.Slack.IsNull() && !p.Slack.IsUnknown() {
		b.Slack = accessDataSlackToBody(ctx, p.Slack, diags)
	}
	return b
}

func accessDataTenantConditionsToState(ctx context.Context, sent, got *accessDataTenantConditionsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	aws := b.Aws
	if aws == nil && sent != nil {
		aws = sent.Aws
	}
	var awsSent *accessDataAwsBody
	if sent != nil {
		awsSent = sent.Aws
	}
	awsValue := accessDataAwsToState(awsSent, aws, gen.AwsValue{}.AttributeTypes(ctx), diags)
	claudeai := b.Claudeai
	if claudeai == nil && sent != nil {
		claudeai = sent.Claudeai
	}
	var claudeaiSent *accessDataClaudeaiBody
	if sent != nil {
		claudeaiSent = sent.Claudeai
	}
	claudeaiValue := accessDataClaudeaiToState(claudeaiSent, claudeai, gen.ClaudeaiValue{}.AttributeTypes(ctx), diags)
	github := b.Github
	if github == nil && sent != nil {
		github = sent.Github
	}
	var githubSent *accessDataGithubBody
	if sent != nil {
		githubSent = sent.Github
	}
	githubValue := accessDataGithubToState(githubSent, github, gen.GithubValue{}.AttributeTypes(ctx), diags)
	google := b.Google
	if google == nil && sent != nil {
		google = sent.Google
	}
	var googleSent *accessDataGoogleBody
	if sent != nil {
		googleSent = sent.Google
	}
	googleValue := accessDataGoogleToState(googleSent, google, gen.GoogleValue{}.AttributeTypes(ctx), diags)
	googleCloudConsole := b.GoogleCloudConsole
	if googleCloudConsole == nil && sent != nil {
		googleCloudConsole = sent.GoogleCloudConsole
	}
	var googleCloudConsoleSent *accessDataGoogleCloudConsoleBody
	if sent != nil {
		googleCloudConsoleSent = sent.GoogleCloudConsole
	}
	googleCloudConsoleValue := accessDataGoogleCloudConsoleToState(googleCloudConsoleSent, googleCloudConsole, gen.GoogleCloudConsoleValue{}.AttributeTypes(ctx), diags)
	microsoft365 := b.Microsoft365
	if microsoft365 == nil && sent != nil {
		microsoft365 = sent.Microsoft365
	}
	var microsoft365Sent *accessDataMicrosoft365Body
	if sent != nil {
		microsoft365Sent = sent.Microsoft365
	}
	microsoft365Value := accessDataMicrosoft365ToState(microsoft365Sent, microsoft365, gen.Microsoft365Value{}.AttributeTypes(ctx), diags)
	openai := b.Openai
	if openai == nil && sent != nil {
		openai = sent.Openai
	}
	var openaiSent *accessDataOpenaiBody
	if sent != nil {
		openaiSent = sent.Openai
	}
	openaiValue := accessDataOpenaiToState(openaiSent, openai, gen.OpenaiValue{}.AttributeTypes(ctx), diags)
	slack := b.Slack
	if slack == nil && sent != nil {
		slack = sent.Slack
	}
	var slackSent *accessDataSlackBody
	if sent != nil {
		slackSent = sent.Slack
	}
	slackValue := accessDataSlackToState(slackSent, slack, gen.SlackValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"aws":                  awsValue,
		"claudeai":             claudeaiValue,
		"github":               githubValue,
		"google":               googleValue,
		"google_cloud_console": googleCloudConsoleValue,
		"microsoft365":         microsoft365Value,
		"openai":               openaiValue,
		"slack":                slackValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- applications

type accessDataApplicationsPlan struct {
	ApplicationGroups    basetypes.ObjectValue `tfsdk:"application_groups"`
	ExternalDynamicLists basetypes.ObjectValue `tfsdk:"external_dynamic_lists"`
	LocalDesktop         basetypes.ObjectValue `tfsdk:"local_desktop"`
	NonWeb               basetypes.ObjectValue `tfsdk:"non_web"`
	Private              basetypes.ObjectValue `tfsdk:"private"`
	Saas                 basetypes.ObjectValue `tfsdk:"saas"`
	TenantConditions     basetypes.ObjectValue `tfsdk:"tenant_conditions"`
}

type accessDataApplicationsBody struct {
	ApplicationGroups    *accessDataApplicationGroupsBody    `json:"applicationGroups,omitempty"`
	ExternalDynamicLists *accessDataExternalDynamicListsBody `json:"externalDynamicLists,omitempty"`
	LocalDesktop         *accessDataLocalDesktopBody         `json:"localDesktop,omitempty"`
	NonWeb               *accessDataNonWebBody               `json:"nonWeb,omitempty"`
	Private              *accessDataPrivateBody              `json:"private,omitempty"`
	Saas                 *accessDataSaasBody                 `json:"saas,omitempty"`
	TenantConditions     *accessDataTenantConditionsBody     `json:"tenantConditions,omitempty"`
}

func accessDataApplicationsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataApplicationsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataApplicationsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataApplicationsBody{}
	if !p.ApplicationGroups.IsNull() && !p.ApplicationGroups.IsUnknown() {
		b.ApplicationGroups = accessDataApplicationGroupsToBody(ctx, p.ApplicationGroups, diags)
	}
	if !p.ExternalDynamicLists.IsNull() && !p.ExternalDynamicLists.IsUnknown() {
		b.ExternalDynamicLists = accessDataExternalDynamicListsToBody(ctx, p.ExternalDynamicLists, diags)
	}
	if !p.LocalDesktop.IsNull() && !p.LocalDesktop.IsUnknown() {
		b.LocalDesktop = accessDataLocalDesktopToBody(ctx, p.LocalDesktop, diags)
	}
	if !p.NonWeb.IsNull() && !p.NonWeb.IsUnknown() {
		b.NonWeb = accessDataNonWebToBody(ctx, p.NonWeb, diags)
	}
	if !p.Private.IsNull() && !p.Private.IsUnknown() {
		b.Private = accessDataPrivateToBody(ctx, p.Private, diags)
	}
	if !p.Saas.IsNull() && !p.Saas.IsUnknown() {
		b.Saas = accessDataSaasToBody(ctx, p.Saas, diags)
	}
	if !p.TenantConditions.IsNull() && !p.TenantConditions.IsUnknown() {
		b.TenantConditions = accessDataTenantConditionsToBody(ctx, p.TenantConditions, diags)
	}
	return b
}

func accessDataApplicationsToState(ctx context.Context, sent, got *accessDataApplicationsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	applicationGroups := b.ApplicationGroups
	if applicationGroups == nil && sent != nil {
		applicationGroups = sent.ApplicationGroups
	}
	var applicationGroupsSent *accessDataApplicationGroupsBody
	if sent != nil {
		applicationGroupsSent = sent.ApplicationGroups
	}
	applicationGroupsValue := accessDataApplicationGroupsToState(ctx, applicationGroupsSent, applicationGroups, gen.ApplicationGroupsValue{}.AttributeTypes(ctx), diags)
	externalDynamicLists := b.ExternalDynamicLists
	if externalDynamicLists == nil && sent != nil {
		externalDynamicLists = sent.ExternalDynamicLists
	}
	var externalDynamicListsSent *accessDataExternalDynamicListsBody
	if sent != nil {
		externalDynamicListsSent = sent.ExternalDynamicLists
	}
	externalDynamicListsValue := accessDataExternalDynamicListsToState(ctx, externalDynamicListsSent, externalDynamicLists, gen.ExternalDynamicListsValue{}.AttributeTypes(ctx), diags)
	localDesktop := b.LocalDesktop
	if localDesktop == nil && sent != nil {
		localDesktop = sent.LocalDesktop
	}
	var localDesktopSent *accessDataLocalDesktopBody
	if sent != nil {
		localDesktopSent = sent.LocalDesktop
	}
	localDesktopValue := accessDataLocalDesktopToState(ctx, localDesktopSent, localDesktop, gen.LocalDesktopValue{}.AttributeTypes(ctx), diags)
	nonWeb := b.NonWeb
	if nonWeb == nil && sent != nil {
		nonWeb = sent.NonWeb
	}
	var nonWebSent *accessDataNonWebBody
	if sent != nil {
		nonWebSent = sent.NonWeb
	}
	nonWebValue := accessDataNonWebToState(ctx, nonWebSent, nonWeb, gen.NonWebValue{}.AttributeTypes(ctx), diags)
	private := b.Private
	if private == nil && sent != nil {
		private = sent.Private
	}
	var privateSent *accessDataPrivateBody
	if sent != nil {
		privateSent = sent.Private
	}
	privateValue := accessDataPrivateToState(ctx, privateSent, private, gen.PrivateValue{}.AttributeTypes(ctx), diags)
	saas := b.Saas
	if saas == nil && sent != nil {
		saas = sent.Saas
	}
	var saasSent *accessDataSaasBody
	if sent != nil {
		saasSent = sent.Saas
	}
	saasValue := accessDataSaasToState(ctx, saasSent, saas, gen.SaasValue{}.AttributeTypes(ctx), diags)
	tenantConditions := b.TenantConditions
	if tenantConditions == nil && sent != nil {
		tenantConditions = sent.TenantConditions
	}
	var tenantConditionsSent *accessDataTenantConditionsBody
	if sent != nil {
		tenantConditionsSent = sent.TenantConditions
	}
	tenantConditionsValue := accessDataTenantConditionsToState(ctx, tenantConditionsSent, tenantConditions, gen.TenantConditionsValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"application_groups":     applicationGroupsValue,
		"external_dynamic_lists": externalDynamicListsValue,
		"local_desktop":          localDesktopValue,
		"non_web":                nonWebValue,
		"private":                privateValue,
		"saas":                   saasValue,
		"tenant_conditions":      tenantConditionsValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- camera

type accessDataCameraPlan struct {
	Action types.String `tfsdk:"action"`
}

type accessDataCameraBody struct {
	Action string `json:"action"`
}

func accessDataCameraToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCameraBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCameraPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCameraBody{Action: p.Action.ValueString()}
	return b
}

func accessDataCameraToState(sent, got *accessDataCameraBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action": types.StringValue(b.Action),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------- external_link___

type accessDataExternalLink___Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink___Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink___ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink___Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink___Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink___Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink___ToState(sent, got *accessDataExternalLink___Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------ custom_dialog_text__

type accessDataCustomDialogText__Plan struct {
	Description     types.String          `tfsdk:"description"`
	ExternalLink___ basetypes.ObjectValue `tfsdk:"external_link"`
	Title           types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText__Body struct {
	Description     *string                        `json:"description,omitempty"`
	ExternalLink___ *accessDataExternalLink___Body `json:"externalLink,omitempty"`
	Title           string                         `json:"title"`
}

func accessDataCustomDialogText__ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText__Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText__Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText__Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink___.IsNull() && !p.ExternalLink___.IsUnknown() {
		b.ExternalLink___ = accessDataExternalLink___ToBody(ctx, p.ExternalLink___, diags)
	}
	return b
}

func accessDataCustomDialogText__ToState(ctx context.Context, sent, got *accessDataCustomDialogText__Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink___
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink___
	}
	var externalLinkSent *accessDataExternalLink___Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink___
	}
	externalLinkValue := accessDataExternalLink___ToState(externalLinkSent, externalLink, gen.ExternalLink___Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- user_prompt_

type accessDataUserPrompt_Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt_Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt_Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt_ToState(sent, got *accessDataUserPrompt_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------- data_in

type accessDataDataInPlan struct {
	Action             types.String          `tfsdk:"action"`
	Active             types.Bool            `tfsdk:"active"`
	CustomDialogText__ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	ExcludeElements    types.List            `tfsdk:"exclude_elements"`
	ExcludeOmnibox     types.Bool            `tfsdk:"exclude_omnibox"`
	UserPrompt_        basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataDataInBody struct {
	Action             *string                           `json:"action,omitempty"`
	Active             bool                              `json:"active"`
	CustomDialogText__ *accessDataCustomDialogText__Body `json:"customDialogText,omitempty"`
	ExcludeElements    []string                          `json:"excludeElements,omitempty"`
	ExcludeOmnibox     *bool                             `json:"excludeOmnibox,omitempty"`
	UserPrompt_        *accessDataUserPrompt_Body        `json:"userPrompt,omitempty"`
}

func accessDataDataInToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataDataInBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataDataInPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataDataInBody{Active: p.Active.ValueBool()}
	if !p.Action.IsNull() && !p.Action.IsUnknown() {
		v := p.Action.ValueString()
		b.Action = &v
	}
	if !p.CustomDialogText__.IsNull() && !p.CustomDialogText__.IsUnknown() {
		b.CustomDialogText__ = accessDataCustomDialogText__ToBody(ctx, p.CustomDialogText__, diags)
	}
	if !p.ExcludeElements.IsNull() && !p.ExcludeElements.IsUnknown() {
		diags.Append(p.ExcludeElements.ElementsAs(ctx, &b.ExcludeElements, false)...)
	}
	if !p.ExcludeOmnibox.IsNull() && !p.ExcludeOmnibox.IsUnknown() {
		v := p.ExcludeOmnibox.ValueBool()
		b.ExcludeOmnibox = &v
	}
	if !p.UserPrompt_.IsNull() && !p.UserPrompt_.IsUnknown() {
		b.UserPrompt_ = accessDataUserPrompt_ToBody(ctx, p.UserPrompt_, diags)
	}
	return b
}

func accessDataDataInToState(ctx context.Context, sent, got *accessDataDataInBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	action := b.Action
	if action == nil && sent != nil {
		action = sent.Action
	}
	actionValue := types.StringNull()
	if action != nil {
		actionValue = types.StringValue(*action)
	}
	customDialogText := b.CustomDialogText__
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText__
	}
	var customDialogTextSent *accessDataCustomDialogText__Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText__
	}
	customDialogTextValue := accessDataCustomDialogText__ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText__Value{}.AttributeTypes(ctx), diags)
	excludeElements := b.ExcludeElements
	if excludeElements == nil && sent != nil {
		excludeElements = sent.ExcludeElements
	}
	excludeOmnibox := b.ExcludeOmnibox
	if excludeOmnibox == nil && sent != nil {
		excludeOmnibox = sent.ExcludeOmnibox
	}
	excludeOmniboxValue := types.BoolNull()
	if excludeOmnibox != nil {
		excludeOmniboxValue = types.BoolValue(*excludeOmnibox)
	}
	userPrompt := b.UserPrompt_
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt_
	}
	var userPromptSent *accessDataUserPrompt_Body
	if sent != nil {
		userPromptSent = sent.UserPrompt_
	}
	userPromptValue := accessDataUserPrompt_ToState(userPromptSent, userPrompt, gen.UserPrompt_Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             actionValue,
		"active":             types.BoolValue(b.Active),
		"custom_dialog_text": customDialogTextValue,
		"exclude_elements":   stringsToState(excludeElements, diags),
		"exclude_omnibox":    excludeOmniboxValue,
		"user_prompt":        userPromptValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------- external_link____

type accessDataExternalLink____Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink____Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink____ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink____Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink____Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink____Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink____ToState(sent, got *accessDataExternalLink____Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------- custom_dialog_text___

type accessDataCustomDialogText___Plan struct {
	Description      types.String          `tfsdk:"description"`
	ExternalLink____ basetypes.ObjectValue `tfsdk:"external_link"`
	Title            types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText___Body struct {
	Description      *string                         `json:"description,omitempty"`
	ExternalLink____ *accessDataExternalLink____Body `json:"externalLink,omitempty"`
	Title            string                          `json:"title"`
}

func accessDataCustomDialogText___ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText___Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText___Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText___Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink____.IsNull() && !p.ExternalLink____.IsUnknown() {
		b.ExternalLink____ = accessDataExternalLink____ToBody(ctx, p.ExternalLink____, diags)
	}
	return b
}

func accessDataCustomDialogText___ToState(ctx context.Context, sent, got *accessDataCustomDialogText___Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink____
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink____
	}
	var externalLinkSent *accessDataExternalLink____Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink____
	}
	externalLinkValue := accessDataExternalLink____ToState(externalLinkSent, externalLink, gen.ExternalLink____Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- user_prompt__

type accessDataUserPrompt__Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt__Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt__ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt__Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt__Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt__Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt__ToState(sent, got *accessDataUserPrompt__Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ data_out

type accessDataDataOutPlan struct {
	Action              types.String          `tfsdk:"action"`
	Active              types.Bool            `tfsdk:"active"`
	CustomDialogText___ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	ExcludeElements     types.List            `tfsdk:"exclude_elements"`
	ExcludeOmnibox      types.Bool            `tfsdk:"exclude_omnibox"`
	UserPrompt__        basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataDataOutBody struct {
	Action              *string                            `json:"action,omitempty"`
	Active              bool                               `json:"active"`
	CustomDialogText___ *accessDataCustomDialogText___Body `json:"customDialogText,omitempty"`
	ExcludeElements     []string                           `json:"excludeElements,omitempty"`
	ExcludeOmnibox      *bool                              `json:"excludeOmnibox,omitempty"`
	UserPrompt__        *accessDataUserPrompt__Body        `json:"userPrompt,omitempty"`
}

func accessDataDataOutToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataDataOutBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataDataOutPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataDataOutBody{Active: p.Active.ValueBool()}
	if !p.Action.IsNull() && !p.Action.IsUnknown() {
		v := p.Action.ValueString()
		b.Action = &v
	}
	if !p.CustomDialogText___.IsNull() && !p.CustomDialogText___.IsUnknown() {
		b.CustomDialogText___ = accessDataCustomDialogText___ToBody(ctx, p.CustomDialogText___, diags)
	}
	if !p.ExcludeElements.IsNull() && !p.ExcludeElements.IsUnknown() {
		diags.Append(p.ExcludeElements.ElementsAs(ctx, &b.ExcludeElements, false)...)
	}
	if !p.ExcludeOmnibox.IsNull() && !p.ExcludeOmnibox.IsUnknown() {
		v := p.ExcludeOmnibox.ValueBool()
		b.ExcludeOmnibox = &v
	}
	if !p.UserPrompt__.IsNull() && !p.UserPrompt__.IsUnknown() {
		b.UserPrompt__ = accessDataUserPrompt__ToBody(ctx, p.UserPrompt__, diags)
	}
	return b
}

func accessDataDataOutToState(ctx context.Context, sent, got *accessDataDataOutBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	action := b.Action
	if action == nil && sent != nil {
		action = sent.Action
	}
	actionValue := types.StringNull()
	if action != nil {
		actionValue = types.StringValue(*action)
	}
	customDialogText := b.CustomDialogText___
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText___
	}
	var customDialogTextSent *accessDataCustomDialogText___Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText___
	}
	customDialogTextValue := accessDataCustomDialogText___ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText___Value{}.AttributeTypes(ctx), diags)
	excludeElements := b.ExcludeElements
	if excludeElements == nil && sent != nil {
		excludeElements = sent.ExcludeElements
	}
	excludeOmnibox := b.ExcludeOmnibox
	if excludeOmnibox == nil && sent != nil {
		excludeOmnibox = sent.ExcludeOmnibox
	}
	excludeOmniboxValue := types.BoolNull()
	if excludeOmnibox != nil {
		excludeOmniboxValue = types.BoolValue(*excludeOmnibox)
	}
	userPrompt := b.UserPrompt__
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt__
	}
	var userPromptSent *accessDataUserPrompt__Body
	if sent != nil {
		userPromptSent = sent.UserPrompt__
	}
	userPromptValue := accessDataUserPrompt__ToState(userPromptSent, userPrompt, gen.UserPrompt__Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             actionValue,
		"active":             types.BoolValue(b.Active),
		"custom_dialog_text": customDialogTextValue,
		"exclude_elements":   stringsToState(excludeElements, diags),
		"exclude_omnibox":    excludeOmniboxValue,
		"user_prompt":        userPromptValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------- clipboard

type accessDataClipboardPlan struct {
	DataIn  basetypes.ObjectValue `tfsdk:"data_in"`
	DataOut basetypes.ObjectValue `tfsdk:"data_out"`
}

type accessDataClipboardBody struct {
	DataIn  *accessDataDataInBody  `json:"dataIn,omitempty"`
	DataOut *accessDataDataOutBody `json:"dataOut,omitempty"`
}

func accessDataClipboardToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataClipboardBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataClipboardPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataClipboardBody{}
	if !p.DataIn.IsNull() && !p.DataIn.IsUnknown() {
		b.DataIn = accessDataDataInToBody(ctx, p.DataIn, diags)
	}
	if !p.DataOut.IsNull() && !p.DataOut.IsUnknown() {
		b.DataOut = accessDataDataOutToBody(ctx, p.DataOut, diags)
	}
	return b
}

func accessDataClipboardToState(ctx context.Context, sent, got *accessDataClipboardBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	dataIn := b.DataIn
	if dataIn == nil && sent != nil {
		dataIn = sent.DataIn
	}
	var dataInSent *accessDataDataInBody
	if sent != nil {
		dataInSent = sent.DataIn
	}
	dataInValue := accessDataDataInToState(ctx, dataInSent, dataIn, gen.DataInValue{}.AttributeTypes(ctx), diags)
	dataOut := b.DataOut
	if dataOut == nil && sent != nil {
		dataOut = sent.DataOut
	}
	var dataOutSent *accessDataDataOutBody
	if sent != nil {
		dataOutSent = sent.DataOut
	}
	dataOutValue := accessDataDataOutToState(ctx, dataOutSent, dataOut, gen.DataOutValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"data_in":  dataInValue,
		"data_out": dataOutValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- custom_http_header

type accessDataCustomHttpHeaderPlan struct {
	CustomHeaderName  types.String `tfsdk:"custom_header_name"`
	CustomHeaderValue types.String `tfsdk:"custom_header_value"`
	Mode              types.String `tfsdk:"mode"`
}

type accessDataCustomHttpHeaderBody struct {
	CustomHeaderName  *string `json:"customHeaderName,omitempty"`
	CustomHeaderValue *string `json:"customHeaderValue,omitempty"`
	Mode              string  `json:"mode"`
}

func accessDataCustomHttpHeaderToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomHttpHeaderBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomHttpHeaderPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomHttpHeaderBody{Mode: p.Mode.ValueString()}
	if !p.CustomHeaderName.IsNull() && !p.CustomHeaderName.IsUnknown() {
		v := p.CustomHeaderName.ValueString()
		b.CustomHeaderName = &v
	}
	if !p.CustomHeaderValue.IsNull() && !p.CustomHeaderValue.IsUnknown() {
		v := p.CustomHeaderValue.ValueString()
		b.CustomHeaderValue = &v
	}
	return b
}

func accessDataCustomHttpHeaderToState(sent, got *accessDataCustomHttpHeaderBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customHeaderName := b.CustomHeaderName
	if customHeaderName == nil && sent != nil {
		customHeaderName = sent.CustomHeaderName
	}
	customHeaderNameValue := types.StringNull()
	if customHeaderName != nil {
		customHeaderNameValue = types.StringValue(*customHeaderName)
	}
	customHeaderValue := b.CustomHeaderValue
	if customHeaderValue == nil && sent != nil {
		customHeaderValue = sent.CustomHeaderValue
	}
	customHeaderValueValue := types.StringNull()
	if customHeaderValue != nil {
		customHeaderValueValue = types.StringValue(*customHeaderValue)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"custom_header_name":  customHeaderNameValue,
		"custom_header_value": customHeaderValueValue,
		"mode":                types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------- developer_tools_on_web_pages

type accessDataDeveloperToolsOnWebPagesPlan struct {
	Action types.String `tfsdk:"action"`
}

type accessDataDeveloperToolsOnWebPagesBody struct {
	Action string `json:"action"`
}

func accessDataDeveloperToolsOnWebPagesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataDeveloperToolsOnWebPagesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataDeveloperToolsOnWebPagesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataDeveloperToolsOnWebPagesBody{Action: p.Action.ValueString()}
	return b
}

func accessDataDeveloperToolsOnWebPagesToState(sent, got *accessDataDeveloperToolsOnWebPagesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action": types.StringValue(b.Action),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------- dlp_profile

type accessDataDlpProfilePlan struct {
	Id   types.String `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
}

type accessDataDlpProfileBody struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

func accessDataDlpProfileToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataDlpProfileBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataDlpProfilePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataDlpProfileBody{Id: p.Id.ValueString(), Name: p.Name.ValueString()}
	return b
}

func accessDataDlpProfileToState(sent, got *accessDataDlpProfileBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"id":   types.StringValue(b.Id),
		"name": types.StringValue(b.Name),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------ user_prompt___

type accessDataUserPrompt___Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt___Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt___ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt___Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt___Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt___Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt___ToState(sent, got *accessDataUserPrompt___Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- before_download

type accessDataBeforeDownloadPlan struct {
	MfaRequired   types.Bool            `tfsdk:"mfa_required"`
	UserPrompt___ basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataBeforeDownloadBody struct {
	MfaRequired   *bool                        `json:"mfaRequired,omitempty"`
	UserPrompt___ *accessDataUserPrompt___Body `json:"userPrompt,omitempty"`
}

func accessDataBeforeDownloadToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataBeforeDownloadBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataBeforeDownloadPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataBeforeDownloadBody{}
	if !p.MfaRequired.IsNull() && !p.MfaRequired.IsUnknown() {
		v := p.MfaRequired.ValueBool()
		b.MfaRequired = &v
	}
	if !p.UserPrompt___.IsNull() && !p.UserPrompt___.IsUnknown() {
		b.UserPrompt___ = accessDataUserPrompt___ToBody(ctx, p.UserPrompt___, diags)
	}
	return b
}

func accessDataBeforeDownloadToState(ctx context.Context, sent, got *accessDataBeforeDownloadBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	mfaRequired := b.MfaRequired
	if mfaRequired == nil && sent != nil {
		mfaRequired = sent.MfaRequired
	}
	mfaRequiredValue := types.BoolNull()
	if mfaRequired != nil {
		mfaRequiredValue = types.BoolValue(*mfaRequired)
	}
	userPrompt := b.UserPrompt___
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt___
	}
	var userPromptSent *accessDataUserPrompt___Body
	if sent != nil {
		userPromptSent = sent.UserPrompt___
	}
	userPromptValue := accessDataUserPrompt___ToState(userPromptSent, userPrompt, gen.UserPrompt___Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mfa_required": mfaRequiredValue,
		"user_prompt":  userPromptValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- external_link_____

type accessDataExternalLink_____Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink_____Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink_____ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink_____Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink_____Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink_____Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink_____ToState(sent, got *accessDataExternalLink_____Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------- custom_dialog_text____

type accessDataCustomDialogText____Plan struct {
	Description       types.String          `tfsdk:"description"`
	ExternalLink_____ basetypes.ObjectValue `tfsdk:"external_link"`
	Title             types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText____Body struct {
	Description       *string                          `json:"description,omitempty"`
	ExternalLink_____ *accessDataExternalLink_____Body `json:"externalLink,omitempty"`
	Title             string                           `json:"title"`
}

func accessDataCustomDialogText____ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText____Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText____Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText____Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink_____.IsNull() && !p.ExternalLink_____.IsUnknown() {
		b.ExternalLink_____ = accessDataExternalLink_____ToBody(ctx, p.ExternalLink_____, diags)
	}
	return b
}

func accessDataCustomDialogText____ToState(ctx context.Context, sent, got *accessDataCustomDialogText____Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink_____
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink_____
	}
	var externalLinkSent *accessDataExternalLink_____Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink_____
	}
	externalLinkValue := accessDataExternalLink_____ToState(externalLinkSent, externalLink, gen.ExternalLink_____Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------- file_sha256filter

type accessDataFileSha256filterPlan struct {
	Hashes   types.List   `tfsdk:"hashes"`
	Operator types.String `tfsdk:"operator"`
}

type accessDataFileSha256filterBody struct {
	Hashes   []string `json:"hashes"`
	Operator string   `json:"operator"`
}

func accessDataFileSha256filterToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFileSha256filterBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFileSha256filterPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFileSha256filterBody{Operator: p.Operator.ValueString()}
	if !p.Hashes.IsNull() && !p.Hashes.IsUnknown() {
		diags.Append(p.Hashes.ElementsAs(ctx, &b.Hashes, false)...)
	}
	return b
}

func accessDataFileSha256filterToState(sent, got *accessDataFileSha256filterBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	hashes := b.Hashes
	if hashes == nil && sent != nil {
		hashes = sent.Hashes
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"hashes":   stringsToState(hashes, diags),
		"operator": types.StringValue(b.Operator),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- file_size_limit

type accessDataFileSizeLimitPlan struct {
	Operator types.String `tfsdk:"operator"`
	Unit     types.String `tfsdk:"unit"`
	Value    types.Int64  `tfsdk:"value"`
}

type accessDataFileSizeLimitBody struct {
	Operator string  `json:"operator"`
	Unit     *string `json:"unit,omitempty"`
	Value    int64   `json:"value"`
}

func accessDataFileSizeLimitToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFileSizeLimitBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFileSizeLimitPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFileSizeLimitBody{Operator: p.Operator.ValueString(), Value: p.Value.ValueInt64()}
	if !p.Unit.IsNull() && !p.Unit.IsUnknown() {
		v := p.Unit.ValueString()
		b.Unit = &v
	}
	return b
}

func accessDataFileSizeLimitToState(sent, got *accessDataFileSizeLimitBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	unit := b.Unit
	if unit == nil && sent != nil {
		unit = sent.Unit
	}
	unitValue := types.StringNull()
	if unit != nil {
		unitValue = types.StringValue(*unit)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"operator": types.StringValue(b.Operator),
		"unit":     unitValue,
		"value":    types.Int64Value(b.Value),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------- file_type_filter

type accessDataFileTypeFilterPlan struct {
	CustomExtensions types.List   `tfsdk:"custom_extensions"`
	Operator         types.String `tfsdk:"operator"`
	PredefinedTypes  types.List   `tfsdk:"predefined_types"`
}

type accessDataFileTypeFilterBody struct {
	CustomExtensions []string `json:"customExtensions,omitempty"`
	Operator         string   `json:"operator"`
	PredefinedTypes  []string `json:"predefinedTypes,omitempty"`
}

func accessDataFileTypeFilterToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFileTypeFilterBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFileTypeFilterPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFileTypeFilterBody{Operator: p.Operator.ValueString()}
	if !p.CustomExtensions.IsNull() && !p.CustomExtensions.IsUnknown() {
		diags.Append(p.CustomExtensions.ElementsAs(ctx, &b.CustomExtensions, false)...)
	}
	if !p.PredefinedTypes.IsNull() && !p.PredefinedTypes.IsUnknown() {
		diags.Append(p.PredefinedTypes.ElementsAs(ctx, &b.PredefinedTypes, false)...)
	}
	return b
}

func accessDataFileTypeFilterToState(sent, got *accessDataFileTypeFilterBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customExtensions := b.CustomExtensions
	if customExtensions == nil && sent != nil {
		customExtensions = sent.CustomExtensions
	}
	predefinedTypes := b.PredefinedTypes
	if predefinedTypes == nil && sent != nil {
		predefinedTypes = sent.PredefinedTypes
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"custom_extensions": stringsToState(customExtensions, diags),
		"operator":          types.StringValue(b.Operator),
		"predefined_types":  stringsToState(predefinedTypes, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- file_download

type accessDataFileDownloadPlan struct {
	Action                   types.String          `tfsdk:"action"`
	AllowOpenOutsideBrowser  types.Bool            `tfsdk:"allow_open_outside_browser"`
	ApplyOn                  types.String          `tfsdk:"apply_on"`
	BeforeDownload           basetypes.ObjectValue `tfsdk:"before_download"`
	CloudStorageProvider     types.String          `tfsdk:"cloud_storage_provider"`
	CloudStorageProviderName types.String          `tfsdk:"cloud_storage_provider_name"`
	CustomDialogText____     basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	FileSha256filter         basetypes.ObjectValue `tfsdk:"file_sha256filter"`
	FileSizeLimit            basetypes.ObjectValue `tfsdk:"file_size_limit"`
	FileTypeFilter           basetypes.ObjectValue `tfsdk:"file_type_filter"`
}

type accessDataFileDownloadBody struct {
	Action                   string                              `json:"action"`
	AllowOpenOutsideBrowser  *bool                               `json:"allowOpenOutsideBrowser,omitempty"`
	ApplyOn                  *string                             `json:"applyOn,omitempty"`
	BeforeDownload           *accessDataBeforeDownloadBody       `json:"beforeDownload,omitempty"`
	CloudStorageProvider     *string                             `json:"cloudStorageProvider,omitempty"`
	CloudStorageProviderName *string                             `json:"cloudStorageProviderName,omitempty"`
	CustomDialogText____     *accessDataCustomDialogText____Body `json:"customDialogText,omitempty"`
	FileSha256filter         *accessDataFileSha256filterBody     `json:"fileSha256Filter,omitempty"`
	FileSizeLimit            *accessDataFileSizeLimitBody        `json:"fileSizeLimit,omitempty"`
	FileTypeFilter           *accessDataFileTypeFilterBody       `json:"fileTypeFilter,omitempty"`
}

func accessDataFileDownloadToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFileDownloadBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFileDownloadPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFileDownloadBody{Action: p.Action.ValueString()}
	if !p.AllowOpenOutsideBrowser.IsNull() && !p.AllowOpenOutsideBrowser.IsUnknown() {
		v := p.AllowOpenOutsideBrowser.ValueBool()
		b.AllowOpenOutsideBrowser = &v
	}
	if !p.ApplyOn.IsNull() && !p.ApplyOn.IsUnknown() {
		v := p.ApplyOn.ValueString()
		b.ApplyOn = &v
	}
	if !p.BeforeDownload.IsNull() && !p.BeforeDownload.IsUnknown() {
		b.BeforeDownload = accessDataBeforeDownloadToBody(ctx, p.BeforeDownload, diags)
	}
	if !p.CloudStorageProvider.IsNull() && !p.CloudStorageProvider.IsUnknown() {
		v := p.CloudStorageProvider.ValueString()
		b.CloudStorageProvider = &v
	}
	if !p.CloudStorageProviderName.IsNull() && !p.CloudStorageProviderName.IsUnknown() {
		v := p.CloudStorageProviderName.ValueString()
		b.CloudStorageProviderName = &v
	}
	if !p.CustomDialogText____.IsNull() && !p.CustomDialogText____.IsUnknown() {
		b.CustomDialogText____ = accessDataCustomDialogText____ToBody(ctx, p.CustomDialogText____, diags)
	}
	if !p.FileSha256filter.IsNull() && !p.FileSha256filter.IsUnknown() {
		b.FileSha256filter = accessDataFileSha256filterToBody(ctx, p.FileSha256filter, diags)
	}
	if !p.FileSizeLimit.IsNull() && !p.FileSizeLimit.IsUnknown() {
		b.FileSizeLimit = accessDataFileSizeLimitToBody(ctx, p.FileSizeLimit, diags)
	}
	if !p.FileTypeFilter.IsNull() && !p.FileTypeFilter.IsUnknown() {
		b.FileTypeFilter = accessDataFileTypeFilterToBody(ctx, p.FileTypeFilter, diags)
	}
	return b
}

func accessDataFileDownloadToState(ctx context.Context, sent, got *accessDataFileDownloadBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	allowOpenOutsideBrowser := b.AllowOpenOutsideBrowser
	if allowOpenOutsideBrowser == nil && sent != nil {
		allowOpenOutsideBrowser = sent.AllowOpenOutsideBrowser
	}
	allowOpenOutsideBrowserValue := types.BoolNull()
	if allowOpenOutsideBrowser != nil {
		allowOpenOutsideBrowserValue = types.BoolValue(*allowOpenOutsideBrowser)
	}
	applyOn := b.ApplyOn
	if applyOn == nil && sent != nil {
		applyOn = sent.ApplyOn
	}
	applyOnValue := types.StringNull()
	if applyOn != nil {
		applyOnValue = types.StringValue(*applyOn)
	}
	beforeDownload := b.BeforeDownload
	if beforeDownload == nil && sent != nil {
		beforeDownload = sent.BeforeDownload
	}
	var beforeDownloadSent *accessDataBeforeDownloadBody
	if sent != nil {
		beforeDownloadSent = sent.BeforeDownload
	}
	beforeDownloadValue := accessDataBeforeDownloadToState(ctx, beforeDownloadSent, beforeDownload, gen.BeforeDownloadValue{}.AttributeTypes(ctx), diags)
	cloudStorageProvider := b.CloudStorageProvider
	if cloudStorageProvider == nil && sent != nil {
		cloudStorageProvider = sent.CloudStorageProvider
	}
	cloudStorageProviderValue := types.StringNull()
	if cloudStorageProvider != nil {
		cloudStorageProviderValue = types.StringValue(*cloudStorageProvider)
	}
	cloudStorageProviderName := b.CloudStorageProviderName
	if cloudStorageProviderName == nil && sent != nil {
		cloudStorageProviderName = sent.CloudStorageProviderName
	}
	cloudStorageProviderNameValue := types.StringNull()
	if cloudStorageProviderName != nil {
		cloudStorageProviderNameValue = types.StringValue(*cloudStorageProviderName)
	}
	customDialogText := b.CustomDialogText____
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText____
	}
	var customDialogTextSent *accessDataCustomDialogText____Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText____
	}
	customDialogTextValue := accessDataCustomDialogText____ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText____Value{}.AttributeTypes(ctx), diags)
	fileSha256filter := b.FileSha256filter
	if fileSha256filter == nil && sent != nil {
		fileSha256filter = sent.FileSha256filter
	}
	var fileSha256filterSent *accessDataFileSha256filterBody
	if sent != nil {
		fileSha256filterSent = sent.FileSha256filter
	}
	fileSha256filterValue := accessDataFileSha256filterToState(fileSha256filterSent, fileSha256filter, gen.FileSha256filterValue{}.AttributeTypes(ctx), diags)
	fileSizeLimit := b.FileSizeLimit
	if fileSizeLimit == nil && sent != nil {
		fileSizeLimit = sent.FileSizeLimit
	}
	var fileSizeLimitSent *accessDataFileSizeLimitBody
	if sent != nil {
		fileSizeLimitSent = sent.FileSizeLimit
	}
	fileSizeLimitValue := accessDataFileSizeLimitToState(fileSizeLimitSent, fileSizeLimit, gen.FileSizeLimitValue{}.AttributeTypes(ctx), diags)
	fileTypeFilter := b.FileTypeFilter
	if fileTypeFilter == nil && sent != nil {
		fileTypeFilter = sent.FileTypeFilter
	}
	var fileTypeFilterSent *accessDataFileTypeFilterBody
	if sent != nil {
		fileTypeFilterSent = sent.FileTypeFilter
	}
	fileTypeFilterValue := accessDataFileTypeFilterToState(fileTypeFilterSent, fileTypeFilter, gen.FileTypeFilterValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                      types.StringValue(b.Action),
		"allow_open_outside_browser":  allowOpenOutsideBrowserValue,
		"apply_on":                    applyOnValue,
		"before_download":             beforeDownloadValue,
		"cloud_storage_provider":      cloudStorageProviderValue,
		"cloud_storage_provider_name": cloudStorageProviderNameValue,
		"custom_dialog_text":          customDialogTextValue,
		"file_sha256filter":           fileSha256filterValue,
		"file_size_limit":             fileSizeLimitValue,
		"file_type_filter":            fileTypeFilterValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- user_prompt____

type accessDataUserPrompt____Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt____Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt____ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt____Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt____Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt____Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt____ToState(sent, got *accessDataUserPrompt____Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- before_upload

type accessDataBeforeUploadPlan struct {
	MfaRequired    types.Bool            `tfsdk:"mfa_required"`
	UserPrompt____ basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataBeforeUploadBody struct {
	MfaRequired    *bool                         `json:"mfaRequired,omitempty"`
	UserPrompt____ *accessDataUserPrompt____Body `json:"userPrompt,omitempty"`
}

func accessDataBeforeUploadToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataBeforeUploadBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataBeforeUploadPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataBeforeUploadBody{}
	if !p.MfaRequired.IsNull() && !p.MfaRequired.IsUnknown() {
		v := p.MfaRequired.ValueBool()
		b.MfaRequired = &v
	}
	if !p.UserPrompt____.IsNull() && !p.UserPrompt____.IsUnknown() {
		b.UserPrompt____ = accessDataUserPrompt____ToBody(ctx, p.UserPrompt____, diags)
	}
	return b
}

func accessDataBeforeUploadToState(ctx context.Context, sent, got *accessDataBeforeUploadBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	mfaRequired := b.MfaRequired
	if mfaRequired == nil && sent != nil {
		mfaRequired = sent.MfaRequired
	}
	mfaRequiredValue := types.BoolNull()
	if mfaRequired != nil {
		mfaRequiredValue = types.BoolValue(*mfaRequired)
	}
	userPrompt := b.UserPrompt____
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt____
	}
	var userPromptSent *accessDataUserPrompt____Body
	if sent != nil {
		userPromptSent = sent.UserPrompt____
	}
	userPromptValue := accessDataUserPrompt____ToState(userPromptSent, userPrompt, gen.UserPrompt____Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mfa_required": mfaRequiredValue,
		"user_prompt":  userPromptValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------- external_link______

type accessDataExternalLink______Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink______Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink______ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink______Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink______Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink______Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink______ToState(sent, got *accessDataExternalLink______Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------- custom_dialog_text_____

type accessDataCustomDialogText_____Plan struct {
	Description        types.String          `tfsdk:"description"`
	ExternalLink______ basetypes.ObjectValue `tfsdk:"external_link"`
	Title              types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText_____Body struct {
	Description        *string                           `json:"description,omitempty"`
	ExternalLink______ *accessDataExternalLink______Body `json:"externalLink,omitempty"`
	Title              string                            `json:"title"`
}

func accessDataCustomDialogText_____ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText_____Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText_____Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText_____Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink______.IsNull() && !p.ExternalLink______.IsUnknown() {
		b.ExternalLink______ = accessDataExternalLink______ToBody(ctx, p.ExternalLink______, diags)
	}
	return b
}

func accessDataCustomDialogText_____ToState(ctx context.Context, sent, got *accessDataCustomDialogText_____Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink______
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink______
	}
	var externalLinkSent *accessDataExternalLink______Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink______
	}
	externalLinkValue := accessDataExternalLink______ToState(externalLinkSent, externalLink, gen.ExternalLink______Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- file_sha256filter_

type accessDataFileSha256filter_Plan struct {
	Hashes   types.List   `tfsdk:"hashes"`
	Operator types.String `tfsdk:"operator"`
}

type accessDataFileSha256filter_Body struct {
	Hashes   []string `json:"hashes"`
	Operator string   `json:"operator"`
}

func accessDataFileSha256filter_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFileSha256filter_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFileSha256filter_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFileSha256filter_Body{Operator: p.Operator.ValueString()}
	if !p.Hashes.IsNull() && !p.Hashes.IsUnknown() {
		diags.Append(p.Hashes.ElementsAs(ctx, &b.Hashes, false)...)
	}
	return b
}

func accessDataFileSha256filter_ToState(sent, got *accessDataFileSha256filter_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	hashes := b.Hashes
	if hashes == nil && sent != nil {
		hashes = sent.Hashes
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"hashes":   stringsToState(hashes, diags),
		"operator": types.StringValue(b.Operator),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------- file_size_limit_

type accessDataFileSizeLimit_Plan struct {
	Operator types.String `tfsdk:"operator"`
	Unit     types.String `tfsdk:"unit"`
	Value    types.Int64  `tfsdk:"value"`
}

type accessDataFileSizeLimit_Body struct {
	Operator string  `json:"operator"`
	Unit     *string `json:"unit,omitempty"`
	Value    int64   `json:"value"`
}

func accessDataFileSizeLimit_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFileSizeLimit_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFileSizeLimit_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFileSizeLimit_Body{Operator: p.Operator.ValueString(), Value: p.Value.ValueInt64()}
	if !p.Unit.IsNull() && !p.Unit.IsUnknown() {
		v := p.Unit.ValueString()
		b.Unit = &v
	}
	return b
}

func accessDataFileSizeLimit_ToState(sent, got *accessDataFileSizeLimit_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	unit := b.Unit
	if unit == nil && sent != nil {
		unit = sent.Unit
	}
	unitValue := types.StringNull()
	if unit != nil {
		unitValue = types.StringValue(*unit)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"operator": types.StringValue(b.Operator),
		"unit":     unitValue,
		"value":    types.Int64Value(b.Value),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------- file_type_filter_

type accessDataFileTypeFilter_Plan struct {
	CustomExtensions types.List   `tfsdk:"custom_extensions"`
	Operator         types.String `tfsdk:"operator"`
	PredefinedTypes  types.List   `tfsdk:"predefined_types"`
}

type accessDataFileTypeFilter_Body struct {
	CustomExtensions []string `json:"customExtensions,omitempty"`
	Operator         string   `json:"operator"`
	PredefinedTypes  []string `json:"predefinedTypes,omitempty"`
}

func accessDataFileTypeFilter_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFileTypeFilter_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFileTypeFilter_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFileTypeFilter_Body{Operator: p.Operator.ValueString()}
	if !p.CustomExtensions.IsNull() && !p.CustomExtensions.IsUnknown() {
		diags.Append(p.CustomExtensions.ElementsAs(ctx, &b.CustomExtensions, false)...)
	}
	if !p.PredefinedTypes.IsNull() && !p.PredefinedTypes.IsUnknown() {
		diags.Append(p.PredefinedTypes.ElementsAs(ctx, &b.PredefinedTypes, false)...)
	}
	return b
}

func accessDataFileTypeFilter_ToState(sent, got *accessDataFileTypeFilter_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customExtensions := b.CustomExtensions
	if customExtensions == nil && sent != nil {
		customExtensions = sent.CustomExtensions
	}
	predefinedTypes := b.PredefinedTypes
	if predefinedTypes == nil && sent != nil {
		predefinedTypes = sent.PredefinedTypes
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"custom_extensions": stringsToState(customExtensions, diags),
		"operator":          types.StringValue(b.Operator),
		"predefined_types":  stringsToState(predefinedTypes, diags),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------- file_upload

type accessDataFileUploadPlan struct {
	Action                types.String          `tfsdk:"action"`
	ApplyOn               types.String          `tfsdk:"apply_on"`
	BeforeUpload          basetypes.ObjectValue `tfsdk:"before_upload"`
	CustomDialogText_____ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	FileSha256filter_     basetypes.ObjectValue `tfsdk:"file_sha256filter"`
	FileSizeLimit_        basetypes.ObjectValue `tfsdk:"file_size_limit"`
	FileTypeFilter_       basetypes.ObjectValue `tfsdk:"file_type_filter"`
}

type accessDataFileUploadBody struct {
	Action                string                               `json:"action"`
	ApplyOn               *string                              `json:"applyOn,omitempty"`
	BeforeUpload          *accessDataBeforeUploadBody          `json:"beforeUpload,omitempty"`
	CustomDialogText_____ *accessDataCustomDialogText_____Body `json:"customDialogText,omitempty"`
	FileSha256filter_     *accessDataFileSha256filter_Body     `json:"fileSha256Filter,omitempty"`
	FileSizeLimit_        *accessDataFileSizeLimit_Body        `json:"fileSizeLimit,omitempty"`
	FileTypeFilter_       *accessDataFileTypeFilter_Body       `json:"fileTypeFilter,omitempty"`
}

func accessDataFileUploadToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFileUploadBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFileUploadPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFileUploadBody{Action: p.Action.ValueString()}
	if !p.ApplyOn.IsNull() && !p.ApplyOn.IsUnknown() {
		v := p.ApplyOn.ValueString()
		b.ApplyOn = &v
	}
	if !p.BeforeUpload.IsNull() && !p.BeforeUpload.IsUnknown() {
		b.BeforeUpload = accessDataBeforeUploadToBody(ctx, p.BeforeUpload, diags)
	}
	if !p.CustomDialogText_____.IsNull() && !p.CustomDialogText_____.IsUnknown() {
		b.CustomDialogText_____ = accessDataCustomDialogText_____ToBody(ctx, p.CustomDialogText_____, diags)
	}
	if !p.FileSha256filter_.IsNull() && !p.FileSha256filter_.IsUnknown() {
		b.FileSha256filter_ = accessDataFileSha256filter_ToBody(ctx, p.FileSha256filter_, diags)
	}
	if !p.FileSizeLimit_.IsNull() && !p.FileSizeLimit_.IsUnknown() {
		b.FileSizeLimit_ = accessDataFileSizeLimit_ToBody(ctx, p.FileSizeLimit_, diags)
	}
	if !p.FileTypeFilter_.IsNull() && !p.FileTypeFilter_.IsUnknown() {
		b.FileTypeFilter_ = accessDataFileTypeFilter_ToBody(ctx, p.FileTypeFilter_, diags)
	}
	return b
}

func accessDataFileUploadToState(ctx context.Context, sent, got *accessDataFileUploadBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	applyOn := b.ApplyOn
	if applyOn == nil && sent != nil {
		applyOn = sent.ApplyOn
	}
	applyOnValue := types.StringNull()
	if applyOn != nil {
		applyOnValue = types.StringValue(*applyOn)
	}
	beforeUpload := b.BeforeUpload
	if beforeUpload == nil && sent != nil {
		beforeUpload = sent.BeforeUpload
	}
	var beforeUploadSent *accessDataBeforeUploadBody
	if sent != nil {
		beforeUploadSent = sent.BeforeUpload
	}
	beforeUploadValue := accessDataBeforeUploadToState(ctx, beforeUploadSent, beforeUpload, gen.BeforeUploadValue{}.AttributeTypes(ctx), diags)
	customDialogText := b.CustomDialogText_____
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText_____
	}
	var customDialogTextSent *accessDataCustomDialogText_____Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText_____
	}
	customDialogTextValue := accessDataCustomDialogText_____ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText_____Value{}.AttributeTypes(ctx), diags)
	fileSha256filter := b.FileSha256filter_
	if fileSha256filter == nil && sent != nil {
		fileSha256filter = sent.FileSha256filter_
	}
	var fileSha256filterSent *accessDataFileSha256filter_Body
	if sent != nil {
		fileSha256filterSent = sent.FileSha256filter_
	}
	fileSha256filterValue := accessDataFileSha256filter_ToState(fileSha256filterSent, fileSha256filter, gen.FileSha256filter_Value{}.AttributeTypes(ctx), diags)
	fileSizeLimit := b.FileSizeLimit_
	if fileSizeLimit == nil && sent != nil {
		fileSizeLimit = sent.FileSizeLimit_
	}
	var fileSizeLimitSent *accessDataFileSizeLimit_Body
	if sent != nil {
		fileSizeLimitSent = sent.FileSizeLimit_
	}
	fileSizeLimitValue := accessDataFileSizeLimit_ToState(fileSizeLimitSent, fileSizeLimit, gen.FileSizeLimit_Value{}.AttributeTypes(ctx), diags)
	fileTypeFilter := b.FileTypeFilter_
	if fileTypeFilter == nil && sent != nil {
		fileTypeFilter = sent.FileTypeFilter_
	}
	var fileTypeFilterSent *accessDataFileTypeFilter_Body
	if sent != nil {
		fileTypeFilterSent = sent.FileTypeFilter_
	}
	fileTypeFilterValue := accessDataFileTypeFilter_ToState(fileTypeFilterSent, fileTypeFilter, gen.FileTypeFilter_Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             types.StringValue(b.Action),
		"apply_on":           applyOnValue,
		"before_upload":      beforeUploadValue,
		"custom_dialog_text": customDialogTextValue,
		"file_sha256filter":  fileSha256filterValue,
		"file_size_limit":    fileSizeLimitValue,
		"file_type_filter":   fileTypeFilterValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- file_protection

type accessDataFileProtectionPlan struct {
	FileDownload basetypes.ObjectValue `tfsdk:"file_download"`
	FileUpload   basetypes.ObjectValue `tfsdk:"file_upload"`
}

type accessDataFileProtectionBody struct {
	FileDownload *accessDataFileDownloadBody `json:"fileDownload,omitempty"`
	FileUpload   *accessDataFileUploadBody   `json:"fileUpload,omitempty"`
}

func accessDataFileProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFileProtectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFileProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFileProtectionBody{}
	if !p.FileDownload.IsNull() && !p.FileDownload.IsUnknown() {
		b.FileDownload = accessDataFileDownloadToBody(ctx, p.FileDownload, diags)
	}
	if !p.FileUpload.IsNull() && !p.FileUpload.IsUnknown() {
		b.FileUpload = accessDataFileUploadToBody(ctx, p.FileUpload, diags)
	}
	return b
}

func accessDataFileProtectionToState(ctx context.Context, sent, got *accessDataFileProtectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	fileDownload := b.FileDownload
	if fileDownload == nil && sent != nil {
		fileDownload = sent.FileDownload
	}
	var fileDownloadSent *accessDataFileDownloadBody
	if sent != nil {
		fileDownloadSent = sent.FileDownload
	}
	fileDownloadValue := accessDataFileDownloadToState(ctx, fileDownloadSent, fileDownload, gen.FileDownloadValue{}.AttributeTypes(ctx), diags)
	fileUpload := b.FileUpload
	if fileUpload == nil && sent != nil {
		fileUpload = sent.FileUpload
	}
	var fileUploadSent *accessDataFileUploadBody
	if sent != nil {
		fileUploadSent = sent.FileUpload
	}
	fileUploadValue := accessDataFileUploadToState(ctx, fileUploadSent, fileUpload, gen.FileUploadValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"file_download": fileDownloadValue,
		"file_upload":   fileUploadValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------ external_link_______

type accessDataExternalLink_______Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink_______Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink_______ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink_______Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink_______Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink_______Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink_______ToState(sent, got *accessDataExternalLink_______Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------- custom_dialog_text______

type accessDataCustomDialogText______Plan struct {
	Description         types.String          `tfsdk:"description"`
	ExternalLink_______ basetypes.ObjectValue `tfsdk:"external_link"`
	Title               types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText______Body struct {
	Description         *string                            `json:"description,omitempty"`
	ExternalLink_______ *accessDataExternalLink_______Body `json:"externalLink,omitempty"`
	Title               string                             `json:"title"`
}

func accessDataCustomDialogText______ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText______Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText______Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText______Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink_______.IsNull() && !p.ExternalLink_______.IsUnknown() {
		b.ExternalLink_______ = accessDataExternalLink_______ToBody(ctx, p.ExternalLink_______, diags)
	}
	return b
}

func accessDataCustomDialogText______ToState(ctx context.Context, sent, got *accessDataCustomDialogText______Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink_______
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink_______
	}
	var externalLinkSent *accessDataExternalLink_______Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink_______
	}
	externalLinkValue := accessDataExternalLink_______ToState(externalLinkSent, externalLink, gen.ExternalLink_______Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- gen_aiprompt

type accessDataGenAipromptPlan struct {
	Action                 types.String          `tfsdk:"action"`
	CustomDialogText______ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
}

type accessDataGenAipromptBody struct {
	Action                 string                                `json:"action"`
	CustomDialogText______ *accessDataCustomDialogText______Body `json:"customDialogText,omitempty"`
}

func accessDataGenAipromptToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataGenAipromptBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataGenAipromptPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataGenAipromptBody{Action: p.Action.ValueString()}
	if !p.CustomDialogText______.IsNull() && !p.CustomDialogText______.IsUnknown() {
		b.CustomDialogText______ = accessDataCustomDialogText______ToBody(ctx, p.CustomDialogText______, diags)
	}
	return b
}

func accessDataGenAipromptToState(ctx context.Context, sent, got *accessDataGenAipromptBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customDialogText := b.CustomDialogText______
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText______
	}
	var customDialogTextSent *accessDataCustomDialogText______Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText______
	}
	customDialogTextValue := accessDataCustomDialogText______ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText______Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             types.StringValue(b.Action),
		"custom_dialog_text": customDialogTextValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------- external_link________

type accessDataExternalLink________Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink________Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink________Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink________ToState(sent, got *accessDataExternalLink________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------- custom_dialog_text_______

type accessDataCustomDialogText_______Plan struct {
	Description          types.String          `tfsdk:"description"`
	ExternalLink________ basetypes.ObjectValue `tfsdk:"external_link"`
	Title                types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText_______Body struct {
	Description          *string                             `json:"description,omitempty"`
	ExternalLink________ *accessDataExternalLink________Body `json:"externalLink,omitempty"`
	Title                string                              `json:"title"`
}

func accessDataCustomDialogText_______ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText_______Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText_______Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText_______Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink________.IsNull() && !p.ExternalLink________.IsUnknown() {
		b.ExternalLink________ = accessDataExternalLink________ToBody(ctx, p.ExternalLink________, diags)
	}
	return b
}

func accessDataCustomDialogText_______ToState(ctx context.Context, sent, got *accessDataCustomDialogText_______Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink________
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink________
	}
	var externalLinkSent *accessDataExternalLink________Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink________
	}
	externalLinkValue := accessDataExternalLink________ToState(externalLinkSent, externalLink, gen.ExternalLink________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------- oauth_protection

type accessDataOauthProtectionPlan struct {
	Active     types.Bool `tfsdk:"active"`
	StrictMode types.Bool `tfsdk:"strict_mode"`
}

type accessDataOauthProtectionBody struct {
	Active     bool  `json:"active"`
	StrictMode *bool `json:"strictMode,omitempty"`
}

func accessDataOauthProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataOauthProtectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataOauthProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataOauthProtectionBody{Active: p.Active.ValueBool()}
	if !p.StrictMode.IsNull() && !p.StrictMode.IsUnknown() {
		v := p.StrictMode.ValueBool()
		b.StrictMode = &v
	}
	return b
}

func accessDataOauthProtectionToState(sent, got *accessDataOauthProtectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	strictMode := b.StrictMode
	if strictMode == nil && sent != nil {
		strictMode = sent.StrictMode
	}
	strictModeValue := types.BoolNull()
	if strictMode != nil {
		strictModeValue = types.BoolValue(*strictMode)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"active":      types.BoolValue(b.Active),
		"strict_mode": strictModeValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- live_page_scanning

type accessDataLivePageScanningPlan struct {
	Action                  types.String          `tfsdk:"action"`
	CustomDialogText_______ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	OauthProtection         basetypes.ObjectValue `tfsdk:"oauth_protection"`
}

type accessDataLivePageScanningBody struct {
	Action                  string                                 `json:"action"`
	CustomDialogText_______ *accessDataCustomDialogText_______Body `json:"customDialogText,omitempty"`
	OauthProtection         *accessDataOauthProtectionBody         `json:"oauthProtection,omitempty"`
}

func accessDataLivePageScanningToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataLivePageScanningBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataLivePageScanningPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataLivePageScanningBody{Action: p.Action.ValueString()}
	if !p.CustomDialogText_______.IsNull() && !p.CustomDialogText_______.IsUnknown() {
		b.CustomDialogText_______ = accessDataCustomDialogText_______ToBody(ctx, p.CustomDialogText_______, diags)
	}
	if !p.OauthProtection.IsNull() && !p.OauthProtection.IsUnknown() {
		b.OauthProtection = accessDataOauthProtectionToBody(ctx, p.OauthProtection, diags)
	}
	return b
}

func accessDataLivePageScanningToState(ctx context.Context, sent, got *accessDataLivePageScanningBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customDialogText := b.CustomDialogText_______
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText_______
	}
	var customDialogTextSent *accessDataCustomDialogText_______Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText_______
	}
	customDialogTextValue := accessDataCustomDialogText_______ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText_______Value{}.AttributeTypes(ctx), diags)
	oauthProtection := b.OauthProtection
	if oauthProtection == nil && sent != nil {
		oauthProtection = sent.OauthProtection
	}
	var oauthProtectionSent *accessDataOauthProtectionBody
	if sent != nil {
		oauthProtectionSent = sent.OauthProtection
	}
	oauthProtectionValue := accessDataOauthProtectionToState(oauthProtectionSent, oauthProtection, gen.OauthProtectionValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             types.StringValue(b.Action),
		"custom_dialog_text": customDialogTextValue,
		"oauth_protection":   oauthProtectionValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------- external_link_________

type accessDataExternalLink_________Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink_________Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink_________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink_________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink_________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink_________Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink_________ToState(sent, got *accessDataExternalLink_________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------ custom_dialog_text________

type accessDataCustomDialogText________Plan struct {
	Description           types.String          `tfsdk:"description"`
	ExternalLink_________ basetypes.ObjectValue `tfsdk:"external_link"`
	Title                 types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText________Body struct {
	Description           *string                              `json:"description,omitempty"`
	ExternalLink_________ *accessDataExternalLink_________Body `json:"externalLink,omitempty"`
	Title                 string                               `json:"title"`
}

func accessDataCustomDialogText________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText________Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink_________.IsNull() && !p.ExternalLink_________.IsUnknown() {
		b.ExternalLink_________ = accessDataExternalLink_________ToBody(ctx, p.ExternalLink_________, diags)
	}
	return b
}

func accessDataCustomDialogText________ToState(ctx context.Context, sent, got *accessDataCustomDialogText________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink_________
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink_________
	}
	var externalLinkSent *accessDataExternalLink_________Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink_________
	}
	externalLinkValue := accessDataExternalLink_________ToState(externalLinkSent, externalLink, gen.ExternalLink_________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------- malicious_file_protection

type accessDataMaliciousFileProtectionPlan struct {
	Action                    types.String          `tfsdk:"action"`
	BlockOnScanError          types.Bool            `tfsdk:"block_on_scan_error"`
	BlockOversizedFiles       types.Bool            `tfsdk:"block_oversized_files"`
	BlockUnsupportedFileTypes types.Bool            `tfsdk:"block_unsupported_file_types"`
	CustomDialogText________  basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	DetectionAction           types.String          `tfsdk:"detection_action"`
	Provider                  types.String          `tfsdk:"provider"`
	ScanConfigurationId       types.String          `tfsdk:"scan_configuration_id"`
	ScanDownloads             types.Bool            `tfsdk:"scan_downloads"`
	ScanUploads               types.Bool            `tfsdk:"scan_uploads"`
}

type accessDataMaliciousFileProtectionBody struct {
	Action                    string                                  `json:"action"`
	BlockOnScanError          *bool                                   `json:"blockOnScanError,omitempty"`
	BlockOversizedFiles       *bool                                   `json:"blockOversizedFiles,omitempty"`
	BlockUnsupportedFileTypes *bool                                   `json:"blockUnsupportedFileTypes,omitempty"`
	CustomDialogText________  *accessDataCustomDialogText________Body `json:"customDialogText,omitempty"`
	DetectionAction           *string                                 `json:"detectionAction,omitempty"`
	Provider                  *string                                 `json:"provider,omitempty"`
	ScanConfigurationId       *string                                 `json:"scanConfigurationId,omitempty"`
	ScanDownloads             *bool                                   `json:"scanDownloads,omitempty"`
	ScanUploads               *bool                                   `json:"scanUploads,omitempty"`
}

func accessDataMaliciousFileProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataMaliciousFileProtectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataMaliciousFileProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataMaliciousFileProtectionBody{Action: p.Action.ValueString()}
	if !p.BlockOnScanError.IsNull() && !p.BlockOnScanError.IsUnknown() {
		v := p.BlockOnScanError.ValueBool()
		b.BlockOnScanError = &v
	}
	if !p.BlockOversizedFiles.IsNull() && !p.BlockOversizedFiles.IsUnknown() {
		v := p.BlockOversizedFiles.ValueBool()
		b.BlockOversizedFiles = &v
	}
	if !p.BlockUnsupportedFileTypes.IsNull() && !p.BlockUnsupportedFileTypes.IsUnknown() {
		v := p.BlockUnsupportedFileTypes.ValueBool()
		b.BlockUnsupportedFileTypes = &v
	}
	if !p.CustomDialogText________.IsNull() && !p.CustomDialogText________.IsUnknown() {
		b.CustomDialogText________ = accessDataCustomDialogText________ToBody(ctx, p.CustomDialogText________, diags)
	}
	if !p.DetectionAction.IsNull() && !p.DetectionAction.IsUnknown() {
		v := p.DetectionAction.ValueString()
		b.DetectionAction = &v
	}
	if !p.Provider.IsNull() && !p.Provider.IsUnknown() {
		v := p.Provider.ValueString()
		b.Provider = &v
	}
	if !p.ScanConfigurationId.IsNull() && !p.ScanConfigurationId.IsUnknown() {
		v := p.ScanConfigurationId.ValueString()
		b.ScanConfigurationId = &v
	}
	if !p.ScanDownloads.IsNull() && !p.ScanDownloads.IsUnknown() {
		v := p.ScanDownloads.ValueBool()
		b.ScanDownloads = &v
	}
	if !p.ScanUploads.IsNull() && !p.ScanUploads.IsUnknown() {
		v := p.ScanUploads.ValueBool()
		b.ScanUploads = &v
	}
	return b
}

func accessDataMaliciousFileProtectionToState(ctx context.Context, sent, got *accessDataMaliciousFileProtectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	blockOnScanError := b.BlockOnScanError
	if blockOnScanError == nil && sent != nil {
		blockOnScanError = sent.BlockOnScanError
	}
	blockOnScanErrorValue := types.BoolNull()
	if blockOnScanError != nil {
		blockOnScanErrorValue = types.BoolValue(*blockOnScanError)
	}
	blockOversizedFiles := b.BlockOversizedFiles
	if blockOversizedFiles == nil && sent != nil {
		blockOversizedFiles = sent.BlockOversizedFiles
	}
	blockOversizedFilesValue := types.BoolNull()
	if blockOversizedFiles != nil {
		blockOversizedFilesValue = types.BoolValue(*blockOversizedFiles)
	}
	blockUnsupportedFileTypes := b.BlockUnsupportedFileTypes
	if blockUnsupportedFileTypes == nil && sent != nil {
		blockUnsupportedFileTypes = sent.BlockUnsupportedFileTypes
	}
	blockUnsupportedFileTypesValue := types.BoolNull()
	if blockUnsupportedFileTypes != nil {
		blockUnsupportedFileTypesValue = types.BoolValue(*blockUnsupportedFileTypes)
	}
	customDialogText := b.CustomDialogText________
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText________
	}
	var customDialogTextSent *accessDataCustomDialogText________Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText________
	}
	customDialogTextValue := accessDataCustomDialogText________ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText________Value{}.AttributeTypes(ctx), diags)
	detectionAction := b.DetectionAction
	if detectionAction == nil && sent != nil {
		detectionAction = sent.DetectionAction
	}
	detectionActionValue := types.StringNull()
	if detectionAction != nil {
		detectionActionValue = types.StringValue(*detectionAction)
	}
	provider := b.Provider
	if provider == nil && sent != nil {
		provider = sent.Provider
	}
	providerValue := types.StringNull()
	if provider != nil {
		providerValue = types.StringValue(*provider)
	}
	scanConfigurationId := b.ScanConfigurationId
	if scanConfigurationId == nil && sent != nil {
		scanConfigurationId = sent.ScanConfigurationId
	}
	scanConfigurationIdValue := types.StringNull()
	if scanConfigurationId != nil {
		scanConfigurationIdValue = types.StringValue(*scanConfigurationId)
	}
	scanDownloads := b.ScanDownloads
	if scanDownloads == nil && sent != nil {
		scanDownloads = sent.ScanDownloads
	}
	scanDownloadsValue := types.BoolNull()
	if scanDownloads != nil {
		scanDownloadsValue = types.BoolValue(*scanDownloads)
	}
	scanUploads := b.ScanUploads
	if scanUploads == nil && sent != nil {
		scanUploads = sent.ScanUploads
	}
	scanUploadsValue := types.BoolNull()
	if scanUploads != nil {
		scanUploadsValue = types.BoolValue(*scanUploads)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                       types.StringValue(b.Action),
		"block_on_scan_error":          blockOnScanErrorValue,
		"block_oversized_files":        blockOversizedFilesValue,
		"block_unsupported_file_types": blockUnsupportedFileTypesValue,
		"custom_dialog_text":           customDialogTextValue,
		"detection_action":             detectionActionValue,
		"provider":                     providerValue,
		"scan_configuration_id":        scanConfigurationIdValue,
		"scan_downloads":               scanDownloadsValue,
		"scan_uploads":                 scanUploadsValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- microphone

type accessDataMicrophonePlan struct {
	Action types.String `tfsdk:"action"`
}

type accessDataMicrophoneBody struct {
	Action string `json:"action"`
}

func accessDataMicrophoneToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataMicrophoneBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataMicrophonePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataMicrophoneBody{Action: p.Action.ValueString()}
	return b
}

func accessDataMicrophoneToState(sent, got *accessDataMicrophoneBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action": types.StringValue(b.Action),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------- external_link__________

type accessDataExternalLink__________Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink__________Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink__________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink__________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink__________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink__________Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink__________ToState(sent, got *accessDataExternalLink__________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------- custom_dialog_text_________

type accessDataCustomDialogText_________Plan struct {
	Description            types.String          `tfsdk:"description"`
	ExternalLink__________ basetypes.ObjectValue `tfsdk:"external_link"`
	Title                  types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText_________Body struct {
	Description            *string                               `json:"description,omitempty"`
	ExternalLink__________ *accessDataExternalLink__________Body `json:"externalLink,omitempty"`
	Title                  string                                `json:"title"`
}

func accessDataCustomDialogText_________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText_________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText_________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText_________Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink__________.IsNull() && !p.ExternalLink__________.IsUnknown() {
		b.ExternalLink__________ = accessDataExternalLink__________ToBody(ctx, p.ExternalLink__________, diags)
	}
	return b
}

func accessDataCustomDialogText_________ToState(ctx context.Context, sent, got *accessDataCustomDialogText_________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink__________
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink__________
	}
	var externalLinkSent *accessDataExternalLink__________Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink__________
	}
	externalLinkValue := accessDataExternalLink__________ToState(externalLinkSent, externalLink, gen.ExternalLink__________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------- user_prompt_____

type accessDataUserPrompt_____Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt_____Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt_____ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt_____Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt_____Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt_____Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt_____ToState(sent, got *accessDataUserPrompt_____Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------------- print

type accessDataPrintPlan struct {
	Action                    types.String          `tfsdk:"action"`
	CustomDialogText_________ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	UserPrompt_____           basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataPrintBody struct {
	Action                    string                                   `json:"action"`
	CustomDialogText_________ *accessDataCustomDialogText_________Body `json:"customDialogText,omitempty"`
	UserPrompt_____           *accessDataUserPrompt_____Body           `json:"userPrompt,omitempty"`
}

func accessDataPrintToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataPrintBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataPrintPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataPrintBody{Action: p.Action.ValueString()}
	if !p.CustomDialogText_________.IsNull() && !p.CustomDialogText_________.IsUnknown() {
		b.CustomDialogText_________ = accessDataCustomDialogText_________ToBody(ctx, p.CustomDialogText_________, diags)
	}
	if !p.UserPrompt_____.IsNull() && !p.UserPrompt_____.IsUnknown() {
		b.UserPrompt_____ = accessDataUserPrompt_____ToBody(ctx, p.UserPrompt_____, diags)
	}
	return b
}

func accessDataPrintToState(ctx context.Context, sent, got *accessDataPrintBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customDialogText := b.CustomDialogText_________
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText_________
	}
	var customDialogTextSent *accessDataCustomDialogText_________Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText_________
	}
	customDialogTextValue := accessDataCustomDialogText_________ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText_________Value{}.AttributeTypes(ctx), diags)
	userPrompt := b.UserPrompt_____
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt_____
	}
	var userPromptSent *accessDataUserPrompt_____Body
	if sent != nil {
		userPromptSent = sent.UserPrompt_____
	}
	userPromptValue := accessDataUserPrompt_____ToState(userPromptSent, userPrompt, gen.UserPrompt_____Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             types.StringValue(b.Action),
		"custom_dialog_text": customDialogTextValue,
		"user_prompt":        userPromptValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------- external_link___________

type accessDataExternalLink___________Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink___________Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink___________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink___________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink___________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink___________Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink___________ToState(sent, got *accessDataExternalLink___________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------- custom_dialog_text__________

type accessDataCustomDialogText__________Plan struct {
	Description             types.String          `tfsdk:"description"`
	ExternalLink___________ basetypes.ObjectValue `tfsdk:"external_link"`
	Title                   types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText__________Body struct {
	Description             *string                                `json:"description,omitempty"`
	ExternalLink___________ *accessDataExternalLink___________Body `json:"externalLink,omitempty"`
	Title                   string                                 `json:"title"`
}

func accessDataCustomDialogText__________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText__________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText__________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText__________Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink___________.IsNull() && !p.ExternalLink___________.IsUnknown() {
		b.ExternalLink___________ = accessDataExternalLink___________ToBody(ctx, p.ExternalLink___________, diags)
	}
	return b
}

func accessDataCustomDialogText__________ToState(ctx context.Context, sent, got *accessDataCustomDialogText__________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink___________
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink___________
	}
	var externalLinkSent *accessDataExternalLink___________Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink___________
	}
	externalLinkValue := accessDataExternalLink___________ToState(externalLinkSent, externalLink, gen.ExternalLink___________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------- user_prompt______

type accessDataUserPrompt______Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt______Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt______ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt______Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt______Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt______Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt______ToState(sent, got *accessDataUserPrompt______Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------- read_only_webpage

type accessDataReadOnlyWebpagePlan struct {
	Action                     types.String          `tfsdk:"action"`
	AllowLoginForms            types.Bool            `tfsdk:"allow_login_forms"`
	CustomDialogText__________ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	UserPrompt______           basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataReadOnlyWebpageBody struct {
	Action                     string                                    `json:"action"`
	AllowLoginForms            *bool                                     `json:"allowLoginForms,omitempty"`
	CustomDialogText__________ *accessDataCustomDialogText__________Body `json:"customDialogText,omitempty"`
	UserPrompt______           *accessDataUserPrompt______Body           `json:"userPrompt,omitempty"`
}

func accessDataReadOnlyWebpageToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataReadOnlyWebpageBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataReadOnlyWebpagePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataReadOnlyWebpageBody{Action: p.Action.ValueString()}
	if !p.AllowLoginForms.IsNull() && !p.AllowLoginForms.IsUnknown() {
		v := p.AllowLoginForms.ValueBool()
		b.AllowLoginForms = &v
	}
	if !p.CustomDialogText__________.IsNull() && !p.CustomDialogText__________.IsUnknown() {
		b.CustomDialogText__________ = accessDataCustomDialogText__________ToBody(ctx, p.CustomDialogText__________, diags)
	}
	if !p.UserPrompt______.IsNull() && !p.UserPrompt______.IsUnknown() {
		b.UserPrompt______ = accessDataUserPrompt______ToBody(ctx, p.UserPrompt______, diags)
	}
	return b
}

func accessDataReadOnlyWebpageToState(ctx context.Context, sent, got *accessDataReadOnlyWebpageBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	allowLoginForms := b.AllowLoginForms
	if allowLoginForms == nil && sent != nil {
		allowLoginForms = sent.AllowLoginForms
	}
	allowLoginFormsValue := types.BoolNull()
	if allowLoginForms != nil {
		allowLoginFormsValue = types.BoolValue(*allowLoginForms)
	}
	customDialogText := b.CustomDialogText__________
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText__________
	}
	var customDialogTextSent *accessDataCustomDialogText__________Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText__________
	}
	customDialogTextValue := accessDataCustomDialogText__________ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText__________Value{}.AttributeTypes(ctx), diags)
	userPrompt := b.UserPrompt______
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt______
	}
	var userPromptSent *accessDataUserPrompt______Body
	if sent != nil {
		userPromptSent = sent.UserPrompt______
	}
	userPromptValue := accessDataUserPrompt______ToState(userPromptSent, userPrompt, gen.UserPrompt______Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             types.StringValue(b.Action),
		"allow_login_forms":  allowLoginFormsValue,
		"custom_dialog_text": customDialogTextValue,
		"user_prompt":        userPromptValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- user_prompt_______

type accessDataUserPrompt_______Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt_______Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt_______ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt_______Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt_______Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt_______Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt_______ToState(sent, got *accessDataUserPrompt_______Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- screenshot

type accessDataScreenshotPlan struct {
	Action                       types.String          `tfsdk:"action"`
	AllowBrowserSnippingTool     types.Bool            `tfsdk:"allow_browser_snipping_tool"`
	AllowSpecificScreenShareApps types.Bool            `tfsdk:"allow_specific_screen_share_apps"`
	AllowedApplicationIds        types.List            `tfsdk:"allowed_application_ids"`
	UserPrompt_______            basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataScreenshotBody struct {
	Action                       string                           `json:"action"`
	AllowBrowserSnippingTool     *bool                            `json:"allowBrowserSnippingTool,omitempty"`
	AllowSpecificScreenShareApps *bool                            `json:"allowSpecificScreenShareApps,omitempty"`
	AllowedApplicationIds        []string                         `json:"allowedApplicationIds,omitempty"`
	UserPrompt_______            *accessDataUserPrompt_______Body `json:"userPrompt,omitempty"`
}

func accessDataScreenshotToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataScreenshotBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataScreenshotPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataScreenshotBody{Action: p.Action.ValueString()}
	if !p.AllowBrowserSnippingTool.IsNull() && !p.AllowBrowserSnippingTool.IsUnknown() {
		v := p.AllowBrowserSnippingTool.ValueBool()
		b.AllowBrowserSnippingTool = &v
	}
	if !p.AllowSpecificScreenShareApps.IsNull() && !p.AllowSpecificScreenShareApps.IsUnknown() {
		v := p.AllowSpecificScreenShareApps.ValueBool()
		b.AllowSpecificScreenShareApps = &v
	}
	if !p.AllowedApplicationIds.IsNull() && !p.AllowedApplicationIds.IsUnknown() {
		diags.Append(p.AllowedApplicationIds.ElementsAs(ctx, &b.AllowedApplicationIds, false)...)
	}
	if !p.UserPrompt_______.IsNull() && !p.UserPrompt_______.IsUnknown() {
		b.UserPrompt_______ = accessDataUserPrompt_______ToBody(ctx, p.UserPrompt_______, diags)
	}
	return b
}

func accessDataScreenshotToState(ctx context.Context, sent, got *accessDataScreenshotBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	allowBrowserSnippingTool := b.AllowBrowserSnippingTool
	if allowBrowserSnippingTool == nil && sent != nil {
		allowBrowserSnippingTool = sent.AllowBrowserSnippingTool
	}
	allowBrowserSnippingToolValue := types.BoolNull()
	if allowBrowserSnippingTool != nil {
		allowBrowserSnippingToolValue = types.BoolValue(*allowBrowserSnippingTool)
	}
	allowSpecificScreenShareApps := b.AllowSpecificScreenShareApps
	if allowSpecificScreenShareApps == nil && sent != nil {
		allowSpecificScreenShareApps = sent.AllowSpecificScreenShareApps
	}
	allowSpecificScreenShareAppsValue := types.BoolNull()
	if allowSpecificScreenShareApps != nil {
		allowSpecificScreenShareAppsValue = types.BoolValue(*allowSpecificScreenShareApps)
	}
	allowedApplicationIds := b.AllowedApplicationIds
	if allowedApplicationIds == nil && sent != nil {
		allowedApplicationIds = sent.AllowedApplicationIds
	}
	userPrompt := b.UserPrompt_______
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt_______
	}
	var userPromptSent *accessDataUserPrompt_______Body
	if sent != nil {
		userPromptSent = sent.UserPrompt_______
	}
	userPromptValue := accessDataUserPrompt_______ToState(userPromptSent, userPrompt, gen.UserPrompt_______Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                           types.StringValue(b.Action),
		"allow_browser_snipping_tool":      allowBrowserSnippingToolValue,
		"allow_specific_screen_share_apps": allowSpecificScreenShareAppsValue,
		"allowed_application_ids":          stringsToState(allowedApplicationIds, diags),
		"user_prompt":                      userPromptValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------- share_with_ai_assistant

type accessDataShareWithAiAssistantPlan struct {
	Action types.String `tfsdk:"action"`
}

type accessDataShareWithAiAssistantBody struct {
	Action string `json:"action"`
}

func accessDataShareWithAiAssistantToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataShareWithAiAssistantBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataShareWithAiAssistantPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataShareWithAiAssistantBody{Action: p.Action.ValueString()}
	return b
}

func accessDataShareWithAiAssistantToState(sent, got *accessDataShareWithAiAssistantBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action": types.StringValue(b.Action),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------- external_link____________

type accessDataExternalLink____________Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink____________Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink____________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink____________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink____________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink____________Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink____________ToState(sent, got *accessDataExternalLink____________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------- custom_dialog_text___________

type accessDataCustomDialogText___________Plan struct {
	Description              types.String          `tfsdk:"description"`
	ExternalLink____________ basetypes.ObjectValue `tfsdk:"external_link"`
	Title                    types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText___________Body struct {
	Description              *string                                 `json:"description,omitempty"`
	ExternalLink____________ *accessDataExternalLink____________Body `json:"externalLink,omitempty"`
	Title                    string                                  `json:"title"`
}

func accessDataCustomDialogText___________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText___________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText___________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText___________Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink____________.IsNull() && !p.ExternalLink____________.IsUnknown() {
		b.ExternalLink____________ = accessDataExternalLink____________ToBody(ctx, p.ExternalLink____________, diags)
	}
	return b
}

func accessDataCustomDialogText___________ToState(ctx context.Context, sent, got *accessDataCustomDialogText___________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink____________
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink____________
	}
	var externalLinkSent *accessDataExternalLink____________Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink____________
	}
	externalLinkValue := accessDataExternalLink____________ToState(externalLinkSent, externalLink, gen.ExternalLink____________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------- user_prompt________

type accessDataUserPrompt________Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt________Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt________Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt________ToState(sent, got *accessDataUserPrompt________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- typing_guard

type accessDataTypingGuardPlan struct {
	Action                      types.String          `tfsdk:"action"`
	CustomDialogText___________ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	UserPrompt________          basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataTypingGuardBody struct {
	Action                      string                                     `json:"action"`
	CustomDialogText___________ *accessDataCustomDialogText___________Body `json:"customDialogText,omitempty"`
	UserPrompt________          *accessDataUserPrompt________Body          `json:"userPrompt,omitempty"`
}

func accessDataTypingGuardToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataTypingGuardBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataTypingGuardPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataTypingGuardBody{Action: p.Action.ValueString()}
	if !p.CustomDialogText___________.IsNull() && !p.CustomDialogText___________.IsUnknown() {
		b.CustomDialogText___________ = accessDataCustomDialogText___________ToBody(ctx, p.CustomDialogText___________, diags)
	}
	if !p.UserPrompt________.IsNull() && !p.UserPrompt________.IsUnknown() {
		b.UserPrompt________ = accessDataUserPrompt________ToBody(ctx, p.UserPrompt________, diags)
	}
	return b
}

func accessDataTypingGuardToState(ctx context.Context, sent, got *accessDataTypingGuardBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customDialogText := b.CustomDialogText___________
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText___________
	}
	var customDialogTextSent *accessDataCustomDialogText___________Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText___________
	}
	customDialogTextValue := accessDataCustomDialogText___________ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText___________Value{}.AttributeTypes(ctx), diags)
	userPrompt := b.UserPrompt________
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt________
	}
	var userPromptSent *accessDataUserPrompt________Body
	if sent != nil {
		userPromptSent = sent.UserPrompt________
	}
	userPromptValue := accessDataUserPrompt________ToState(userPromptSent, userPrompt, gen.UserPrompt________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             types.StringValue(b.Action),
		"custom_dialog_text": customDialogTextValue,
		"user_prompt":        userPromptValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- user_agent

type accessDataUserAgentPlan struct {
	AdditionalComponent types.String `tfsdk:"additional_component"`
	Mode                types.String `tfsdk:"mode"`
}

type accessDataUserAgentBody struct {
	AdditionalComponent *string `json:"additionalComponent,omitempty"`
	Mode                string  `json:"mode"`
}

func accessDataUserAgentToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserAgentBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserAgentPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserAgentBody{Mode: p.Mode.ValueString()}
	if !p.AdditionalComponent.IsNull() && !p.AdditionalComponent.IsUnknown() {
		v := p.AdditionalComponent.ValueString()
		b.AdditionalComponent = &v
	}
	return b
}

func accessDataUserAgentToState(sent, got *accessDataUserAgentBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	additionalComponent := b.AdditionalComponent
	if additionalComponent == nil && sent != nil {
		additionalComponent = sent.AdditionalComponent
	}
	additionalComponentValue := types.StringNull()
	if additionalComponent != nil {
		additionalComponentValue = types.StringValue(*additionalComponent)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"additional_component": additionalComponentValue,
		"mode":                 types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------- selectors

type accessDataSelectorsPlan struct {
	Name     types.String `tfsdk:"name"`
	Selector types.String `tfsdk:"selector"`
}

type accessDataSelectorsBody struct {
	Name     string `json:"name"`
	Selector string `json:"selector"`
}

func accessDataSelectorsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSelectorsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSelectorsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSelectorsBody{Name: p.Name.ValueString(), Selector: p.Selector.ValueString()}
	return b
}

func accessDataSelectorsToState(sent, got *accessDataSelectorsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"name":     types.StringValue(b.Name),
		"selector": types.StringValue(b.Selector),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------ web_user_interaction

type accessDataWebUserInteractionPlan struct {
	Action    types.String `tfsdk:"action"`
	Selectors types.List   `tfsdk:"selectors"`
}

type accessDataWebUserInteractionBody struct {
	Action    string                    `json:"action"`
	Selectors []accessDataSelectorsBody `json:"selectors,omitempty"`
}

func accessDataWebUserInteractionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataWebUserInteractionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataWebUserInteractionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataWebUserInteractionBody{Action: p.Action.ValueString()}
	if !p.Selectors.IsNull() && !p.Selectors.IsUnknown() {
		var elems []gen.SelectorsValue
		diags.Append(p.Selectors.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := accessDataSelectorsToBody(ctx, obj, diags); c != nil {
				b.Selectors = append(b.Selectors, *c)
			}
		}
	}
	return b
}

func accessDataWebUserInteractionToState(ctx context.Context, sent, got *accessDataWebUserInteractionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	selectors := b.Selectors
	if selectors == nil && sent != nil {
		selectors = sent.Selectors
	}
	selectorsElem := gen.SelectorsValue{}.Type(ctx)
	selectorsValue := types.ListNull(selectorsElem)
	if selectors != nil {
		elems := make([]attr.Value, 0, len(selectors))
		for i := range selectors {
			ov := accessDataSelectorsToState(nil, &selectors[i], gen.SelectorsValue{}.AttributeTypes(ctx), diags)
			cv, cd := gen.NewSelectorsValue(gen.SelectorsValue{}.AttributeTypes(ctx), ov.Attributes())
			diags.Append(cd...)
			elems = append(elems, cv)
		}
		lv, ld := types.ListValue(selectorsElem, elems)
		diags.Append(ld...)
		selectorsValue = lv
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":    types.StringValue(b.Action),
		"selectors": selectorsValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------ user_prompt_________

type accessDataUserPrompt_________Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt_________Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt_________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt_________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt_________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt_________Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt_________ToState(sent, got *accessDataUserPrompt_________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------ webpage_data_masking

type accessDataWebpageDataMaskingPlan struct {
	Action                types.String          `tfsdk:"action"`
	MaskType              types.String          `tfsdk:"mask_type"`
	UserPrompt_________   basetypes.ObjectValue `tfsdk:"user_prompt"`
	VisibleCharacterCount types.String          `tfsdk:"visible_character_count"`
}

type accessDataWebpageDataMaskingBody struct {
	Action                string                             `json:"action"`
	MaskType              *string                            `json:"maskType,omitempty"`
	UserPrompt_________   *accessDataUserPrompt_________Body `json:"userPrompt,omitempty"`
	VisibleCharacterCount *string                            `json:"visibleCharacterCount,omitempty"`
}

func accessDataWebpageDataMaskingToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataWebpageDataMaskingBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataWebpageDataMaskingPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataWebpageDataMaskingBody{Action: p.Action.ValueString()}
	if !p.MaskType.IsNull() && !p.MaskType.IsUnknown() {
		v := p.MaskType.ValueString()
		b.MaskType = &v
	}
	if !p.UserPrompt_________.IsNull() && !p.UserPrompt_________.IsUnknown() {
		b.UserPrompt_________ = accessDataUserPrompt_________ToBody(ctx, p.UserPrompt_________, diags)
	}
	if !p.VisibleCharacterCount.IsNull() && !p.VisibleCharacterCount.IsUnknown() {
		v := p.VisibleCharacterCount.ValueString()
		b.VisibleCharacterCount = &v
	}
	return b
}

func accessDataWebpageDataMaskingToState(ctx context.Context, sent, got *accessDataWebpageDataMaskingBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	maskType := b.MaskType
	if maskType == nil && sent != nil {
		maskType = sent.MaskType
	}
	maskTypeValue := types.StringNull()
	if maskType != nil {
		maskTypeValue = types.StringValue(*maskType)
	}
	userPrompt := b.UserPrompt_________
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt_________
	}
	var userPromptSent *accessDataUserPrompt_________Body
	if sent != nil {
		userPromptSent = sent.UserPrompt_________
	}
	userPromptValue := accessDataUserPrompt_________ToState(userPromptSent, userPrompt, gen.UserPrompt_________Value{}.AttributeTypes(ctx), diags)
	visibleCharacterCount := b.VisibleCharacterCount
	if visibleCharacterCount == nil && sent != nil {
		visibleCharacterCount = sent.VisibleCharacterCount
	}
	visibleCharacterCountValue := types.StringNull()
	if visibleCharacterCount != nil {
		visibleCharacterCountValue = types.StringValue(*visibleCharacterCount)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                  types.StringValue(b.Action),
		"mask_type":               maskTypeValue,
		"user_prompt":             userPromptValue,
		"visible_character_count": visibleCharacterCountValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ settings

type accessDataSettingsPlan struct {
	DensityLevel      types.String `tfsdk:"density_level"`
	LogoColor         types.String `tfsdk:"logo_color"`
	OpacityPercentage types.Int64  `tfsdk:"opacity_percentage"`
	RotationDegrees   types.String `tfsdk:"rotation_degrees"`
	ShowCompanyLogo   types.Bool   `tfsdk:"show_company_logo"`
	ShowQrCode        types.Bool   `tfsdk:"show_qr_code"`
	ShowTextDetails   types.Bool   `tfsdk:"show_text_details"`
}

type accessDataSettingsBody struct {
	DensityLevel      *string `json:"densityLevel,omitempty"`
	LogoColor         *string `json:"logoColor,omitempty"`
	OpacityPercentage *int64  `json:"opacityPercentage,omitempty"`
	RotationDegrees   *string `json:"rotationDegrees,omitempty"`
	ShowCompanyLogo   *bool   `json:"showCompanyLogo,omitempty"`
	ShowQrCode        *bool   `json:"showQrCode,omitempty"`
	ShowTextDetails   *bool   `json:"showTextDetails,omitempty"`
}

func accessDataSettingsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSettingsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSettingsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSettingsBody{}
	if !p.DensityLevel.IsNull() && !p.DensityLevel.IsUnknown() {
		v := p.DensityLevel.ValueString()
		b.DensityLevel = &v
	}
	if !p.LogoColor.IsNull() && !p.LogoColor.IsUnknown() {
		v := p.LogoColor.ValueString()
		b.LogoColor = &v
	}
	if !p.OpacityPercentage.IsNull() && !p.OpacityPercentage.IsUnknown() {
		v := p.OpacityPercentage.ValueInt64()
		b.OpacityPercentage = &v
	}
	if !p.RotationDegrees.IsNull() && !p.RotationDegrees.IsUnknown() {
		v := p.RotationDegrees.ValueString()
		b.RotationDegrees = &v
	}
	if !p.ShowCompanyLogo.IsNull() && !p.ShowCompanyLogo.IsUnknown() {
		v := p.ShowCompanyLogo.ValueBool()
		b.ShowCompanyLogo = &v
	}
	if !p.ShowQrCode.IsNull() && !p.ShowQrCode.IsUnknown() {
		v := p.ShowQrCode.ValueBool()
		b.ShowQrCode = &v
	}
	if !p.ShowTextDetails.IsNull() && !p.ShowTextDetails.IsUnknown() {
		v := p.ShowTextDetails.ValueBool()
		b.ShowTextDetails = &v
	}
	return b
}

func accessDataSettingsToState(sent, got *accessDataSettingsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	densityLevel := b.DensityLevel
	if densityLevel == nil && sent != nil {
		densityLevel = sent.DensityLevel
	}
	densityLevelValue := types.StringNull()
	if densityLevel != nil {
		densityLevelValue = types.StringValue(*densityLevel)
	}
	logoColor := b.LogoColor
	if logoColor == nil && sent != nil {
		logoColor = sent.LogoColor
	}
	logoColorValue := types.StringNull()
	if logoColor != nil {
		logoColorValue = types.StringValue(*logoColor)
	}
	opacityPercentage := b.OpacityPercentage
	if opacityPercentage == nil && sent != nil {
		opacityPercentage = sent.OpacityPercentage
	}
	opacityPercentageValue := types.Int64Null()
	if opacityPercentage != nil {
		opacityPercentageValue = types.Int64Value(*opacityPercentage)
	}
	rotationDegrees := b.RotationDegrees
	if rotationDegrees == nil && sent != nil {
		rotationDegrees = sent.RotationDegrees
	}
	rotationDegreesValue := types.StringNull()
	if rotationDegrees != nil {
		rotationDegreesValue = types.StringValue(*rotationDegrees)
	}
	showCompanyLogo := b.ShowCompanyLogo
	if showCompanyLogo == nil && sent != nil {
		showCompanyLogo = sent.ShowCompanyLogo
	}
	showCompanyLogoValue := types.BoolNull()
	if showCompanyLogo != nil {
		showCompanyLogoValue = types.BoolValue(*showCompanyLogo)
	}
	showQrCode := b.ShowQrCode
	if showQrCode == nil && sent != nil {
		showQrCode = sent.ShowQrCode
	}
	showQrCodeValue := types.BoolNull()
	if showQrCode != nil {
		showQrCodeValue = types.BoolValue(*showQrCode)
	}
	showTextDetails := b.ShowTextDetails
	if showTextDetails == nil && sent != nil {
		showTextDetails = sent.ShowTextDetails
	}
	showTextDetailsValue := types.BoolNull()
	if showTextDetails != nil {
		showTextDetailsValue = types.BoolValue(*showTextDetails)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"density_level":      densityLevelValue,
		"logo_color":         logoColorValue,
		"opacity_percentage": opacityPercentageValue,
		"rotation_degrees":   rotationDegreesValue,
		"show_company_logo":  showCompanyLogoValue,
		"show_qr_code":       showQrCodeValue,
		"show_text_details":  showTextDetailsValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------ webpage_watermarking

type accessDataWebpageWatermarkingPlan struct {
	Action   types.String          `tfsdk:"action"`
	Settings basetypes.ObjectValue `tfsdk:"settings"`
}

type accessDataWebpageWatermarkingBody struct {
	Action   string                  `json:"action"`
	Settings *accessDataSettingsBody `json:"settings,omitempty"`
}

func accessDataWebpageWatermarkingToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataWebpageWatermarkingBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataWebpageWatermarkingPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataWebpageWatermarkingBody{Action: p.Action.ValueString()}
	if !p.Settings.IsNull() && !p.Settings.IsUnknown() {
		b.Settings = accessDataSettingsToBody(ctx, p.Settings, diags)
	}
	return b
}

func accessDataWebpageWatermarkingToState(ctx context.Context, sent, got *accessDataWebpageWatermarkingBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	settings := b.Settings
	if settings == nil && sent != nil {
		settings = sent.Settings
	}
	var settingsSent *accessDataSettingsBody
	if sent != nil {
		settingsSent = sent.Settings
	}
	settingsValue := accessDataSettingsToState(settingsSent, settings, gen.SettingsValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":   types.StringValue(b.Action),
		"settings": settingsValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- data_controls

type accessDataDataControlsPlan struct {
	BypassDlpProfileValidation types.Bool            `tfsdk:"bypass_dlp_profile_validation"`
	Camera                     basetypes.ObjectValue `tfsdk:"camera"`
	Clipboard                  basetypes.ObjectValue `tfsdk:"clipboard"`
	CustomHttpHeader           basetypes.ObjectValue `tfsdk:"custom_http_header"`
	DeveloperToolsOnWebPages   basetypes.ObjectValue `tfsdk:"developer_tools_on_web_pages"`
	DlpProfile                 basetypes.ObjectValue `tfsdk:"dlp_profile"`
	DlpProfileId               types.String          `tfsdk:"dlp_profile_id"`
	FileProtection             basetypes.ObjectValue `tfsdk:"file_protection"`
	GenAiprompt                basetypes.ObjectValue `tfsdk:"gen_aiprompt"`
	LivePageScanning           basetypes.ObjectValue `tfsdk:"live_page_scanning"`
	MaliciousFileProtection    basetypes.ObjectValue `tfsdk:"malicious_file_protection"`
	Microphone                 basetypes.ObjectValue `tfsdk:"microphone"`
	Print                      basetypes.ObjectValue `tfsdk:"print"`
	ReadOnlyWebpage            basetypes.ObjectValue `tfsdk:"read_only_webpage"`
	Screenshot                 basetypes.ObjectValue `tfsdk:"screenshot"`
	ShareWithAiAssistant       basetypes.ObjectValue `tfsdk:"share_with_ai_assistant"`
	TypingGuard                basetypes.ObjectValue `tfsdk:"typing_guard"`
	UserAgent                  basetypes.ObjectValue `tfsdk:"user_agent"`
	WebUserInteraction         basetypes.ObjectValue `tfsdk:"web_user_interaction"`
	WebpageDataMasking         basetypes.ObjectValue `tfsdk:"webpage_data_masking"`
	WebpageWatermarking        basetypes.ObjectValue `tfsdk:"webpage_watermarking"`
}

type accessDataDataControlsBody struct {
	BypassDlpProfileValidation *bool                                   `json:"bypassDlpProfileValidation,omitempty"`
	Camera                     *accessDataCameraBody                   `json:"camera,omitempty"`
	Clipboard                  *accessDataClipboardBody                `json:"clipboard,omitempty"`
	CustomHttpHeader           *accessDataCustomHttpHeaderBody         `json:"customHttpHeader,omitempty"`
	DeveloperToolsOnWebPages   *accessDataDeveloperToolsOnWebPagesBody `json:"developerToolsOnWebPages,omitempty"`
	DlpProfile                 *accessDataDlpProfileBody               `json:"dlpProfile,omitempty"`
	DlpProfileId               *string                                 `json:"dlpProfileId,omitempty"`
	FileProtection             *accessDataFileProtectionBody           `json:"fileProtection,omitempty"`
	GenAiprompt                *accessDataGenAipromptBody              `json:"genAIPrompt,omitempty"`
	LivePageScanning           *accessDataLivePageScanningBody         `json:"livePageScanning,omitempty"`
	MaliciousFileProtection    *accessDataMaliciousFileProtectionBody  `json:"maliciousFileProtection,omitempty"`
	Microphone                 *accessDataMicrophoneBody               `json:"microphone,omitempty"`
	Print                      *accessDataPrintBody                    `json:"print,omitempty"`
	ReadOnlyWebpage            *accessDataReadOnlyWebpageBody          `json:"readOnlyWebpage,omitempty"`
	Screenshot                 *accessDataScreenshotBody               `json:"screenshot,omitempty"`
	ShareWithAiAssistant       *accessDataShareWithAiAssistantBody     `json:"shareWithAiAssistant,omitempty"`
	TypingGuard                *accessDataTypingGuardBody              `json:"typingGuard,omitempty"`
	UserAgent                  *accessDataUserAgentBody                `json:"userAgent,omitempty"`
	WebUserInteraction         *accessDataWebUserInteractionBody       `json:"webUserInteraction,omitempty"`
	WebpageDataMasking         *accessDataWebpageDataMaskingBody       `json:"webpageDataMasking,omitempty"`
	WebpageWatermarking        *accessDataWebpageWatermarkingBody      `json:"webpageWatermarking,omitempty"`
}

func accessDataDataControlsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataDataControlsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataDataControlsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataDataControlsBody{}
	if !p.BypassDlpProfileValidation.IsNull() && !p.BypassDlpProfileValidation.IsUnknown() {
		v := p.BypassDlpProfileValidation.ValueBool()
		b.BypassDlpProfileValidation = &v
	}
	if !p.Camera.IsNull() && !p.Camera.IsUnknown() {
		b.Camera = accessDataCameraToBody(ctx, p.Camera, diags)
	}
	if !p.Clipboard.IsNull() && !p.Clipboard.IsUnknown() {
		b.Clipboard = accessDataClipboardToBody(ctx, p.Clipboard, diags)
	}
	if !p.CustomHttpHeader.IsNull() && !p.CustomHttpHeader.IsUnknown() {
		b.CustomHttpHeader = accessDataCustomHttpHeaderToBody(ctx, p.CustomHttpHeader, diags)
	}
	if !p.DeveloperToolsOnWebPages.IsNull() && !p.DeveloperToolsOnWebPages.IsUnknown() {
		b.DeveloperToolsOnWebPages = accessDataDeveloperToolsOnWebPagesToBody(ctx, p.DeveloperToolsOnWebPages, diags)
	}
	if !p.DlpProfile.IsNull() && !p.DlpProfile.IsUnknown() {
		b.DlpProfile = accessDataDlpProfileToBody(ctx, p.DlpProfile, diags)
	}
	if !p.DlpProfileId.IsNull() && !p.DlpProfileId.IsUnknown() {
		v := p.DlpProfileId.ValueString()
		b.DlpProfileId = &v
	}
	if !p.FileProtection.IsNull() && !p.FileProtection.IsUnknown() {
		b.FileProtection = accessDataFileProtectionToBody(ctx, p.FileProtection, diags)
	}
	if !p.GenAiprompt.IsNull() && !p.GenAiprompt.IsUnknown() {
		b.GenAiprompt = accessDataGenAipromptToBody(ctx, p.GenAiprompt, diags)
	}
	if !p.LivePageScanning.IsNull() && !p.LivePageScanning.IsUnknown() {
		b.LivePageScanning = accessDataLivePageScanningToBody(ctx, p.LivePageScanning, diags)
	}
	if !p.MaliciousFileProtection.IsNull() && !p.MaliciousFileProtection.IsUnknown() {
		b.MaliciousFileProtection = accessDataMaliciousFileProtectionToBody(ctx, p.MaliciousFileProtection, diags)
	}
	if !p.Microphone.IsNull() && !p.Microphone.IsUnknown() {
		b.Microphone = accessDataMicrophoneToBody(ctx, p.Microphone, diags)
	}
	if !p.Print.IsNull() && !p.Print.IsUnknown() {
		b.Print = accessDataPrintToBody(ctx, p.Print, diags)
	}
	if !p.ReadOnlyWebpage.IsNull() && !p.ReadOnlyWebpage.IsUnknown() {
		b.ReadOnlyWebpage = accessDataReadOnlyWebpageToBody(ctx, p.ReadOnlyWebpage, diags)
	}
	if !p.Screenshot.IsNull() && !p.Screenshot.IsUnknown() {
		b.Screenshot = accessDataScreenshotToBody(ctx, p.Screenshot, diags)
	}
	if !p.ShareWithAiAssistant.IsNull() && !p.ShareWithAiAssistant.IsUnknown() {
		b.ShareWithAiAssistant = accessDataShareWithAiAssistantToBody(ctx, p.ShareWithAiAssistant, diags)
	}
	if !p.TypingGuard.IsNull() && !p.TypingGuard.IsUnknown() {
		b.TypingGuard = accessDataTypingGuardToBody(ctx, p.TypingGuard, diags)
	}
	if !p.UserAgent.IsNull() && !p.UserAgent.IsUnknown() {
		b.UserAgent = accessDataUserAgentToBody(ctx, p.UserAgent, diags)
	}
	if !p.WebUserInteraction.IsNull() && !p.WebUserInteraction.IsUnknown() {
		b.WebUserInteraction = accessDataWebUserInteractionToBody(ctx, p.WebUserInteraction, diags)
	}
	if !p.WebpageDataMasking.IsNull() && !p.WebpageDataMasking.IsUnknown() {
		b.WebpageDataMasking = accessDataWebpageDataMaskingToBody(ctx, p.WebpageDataMasking, diags)
	}
	if !p.WebpageWatermarking.IsNull() && !p.WebpageWatermarking.IsUnknown() {
		b.WebpageWatermarking = accessDataWebpageWatermarkingToBody(ctx, p.WebpageWatermarking, diags)
	}
	return b
}

func accessDataDataControlsToState(ctx context.Context, sent, got *accessDataDataControlsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	bypassDlpProfileValidation := b.BypassDlpProfileValidation
	if bypassDlpProfileValidation == nil && sent != nil {
		bypassDlpProfileValidation = sent.BypassDlpProfileValidation
	}
	bypassDlpProfileValidationValue := types.BoolNull()
	if bypassDlpProfileValidation != nil {
		bypassDlpProfileValidationValue = types.BoolValue(*bypassDlpProfileValidation)
	}
	camera := b.Camera
	if camera == nil && sent != nil {
		camera = sent.Camera
	}
	var cameraSent *accessDataCameraBody
	if sent != nil {
		cameraSent = sent.Camera
	}
	cameraValue := accessDataCameraToState(cameraSent, camera, gen.CameraValue{}.AttributeTypes(ctx), diags)
	clipboard := b.Clipboard
	if clipboard == nil && sent != nil {
		clipboard = sent.Clipboard
	}
	var clipboardSent *accessDataClipboardBody
	if sent != nil {
		clipboardSent = sent.Clipboard
	}
	clipboardValue := accessDataClipboardToState(ctx, clipboardSent, clipboard, gen.ClipboardValue{}.AttributeTypes(ctx), diags)
	customHttpHeader := b.CustomHttpHeader
	if customHttpHeader == nil && sent != nil {
		customHttpHeader = sent.CustomHttpHeader
	}
	var customHttpHeaderSent *accessDataCustomHttpHeaderBody
	if sent != nil {
		customHttpHeaderSent = sent.CustomHttpHeader
	}
	customHttpHeaderValue := accessDataCustomHttpHeaderToState(customHttpHeaderSent, customHttpHeader, gen.CustomHttpHeaderValue{}.AttributeTypes(ctx), diags)
	developerToolsOnWebPages := b.DeveloperToolsOnWebPages
	if developerToolsOnWebPages == nil && sent != nil {
		developerToolsOnWebPages = sent.DeveloperToolsOnWebPages
	}
	var developerToolsOnWebPagesSent *accessDataDeveloperToolsOnWebPagesBody
	if sent != nil {
		developerToolsOnWebPagesSent = sent.DeveloperToolsOnWebPages
	}
	developerToolsOnWebPagesValue := accessDataDeveloperToolsOnWebPagesToState(developerToolsOnWebPagesSent, developerToolsOnWebPages, gen.DeveloperToolsOnWebPagesValue{}.AttributeTypes(ctx), diags)
	dlpProfile := b.DlpProfile
	if dlpProfile == nil && sent != nil {
		dlpProfile = sent.DlpProfile
	}
	var dlpProfileSent *accessDataDlpProfileBody
	if sent != nil {
		dlpProfileSent = sent.DlpProfile
	}
	dlpProfileValue := accessDataDlpProfileToState(dlpProfileSent, dlpProfile, gen.DlpProfileValue{}.AttributeTypes(ctx), diags)
	dlpProfileId := b.DlpProfileId
	if dlpProfileId == nil && sent != nil {
		dlpProfileId = sent.DlpProfileId
	}
	dlpProfileIdValue := types.StringNull()
	if dlpProfileId != nil {
		dlpProfileIdValue = types.StringValue(*dlpProfileId)
	}
	fileProtection := b.FileProtection
	if fileProtection == nil && sent != nil {
		fileProtection = sent.FileProtection
	}
	var fileProtectionSent *accessDataFileProtectionBody
	if sent != nil {
		fileProtectionSent = sent.FileProtection
	}
	fileProtectionValue := accessDataFileProtectionToState(ctx, fileProtectionSent, fileProtection, gen.FileProtectionValue{}.AttributeTypes(ctx), diags)
	genAiprompt := b.GenAiprompt
	if genAiprompt == nil && sent != nil {
		genAiprompt = sent.GenAiprompt
	}
	var genAipromptSent *accessDataGenAipromptBody
	if sent != nil {
		genAipromptSent = sent.GenAiprompt
	}
	genAipromptValue := accessDataGenAipromptToState(ctx, genAipromptSent, genAiprompt, gen.GenAipromptValue{}.AttributeTypes(ctx), diags)
	livePageScanning := b.LivePageScanning
	if livePageScanning == nil && sent != nil {
		livePageScanning = sent.LivePageScanning
	}
	var livePageScanningSent *accessDataLivePageScanningBody
	if sent != nil {
		livePageScanningSent = sent.LivePageScanning
	}
	livePageScanningValue := accessDataLivePageScanningToState(ctx, livePageScanningSent, livePageScanning, gen.LivePageScanningValue{}.AttributeTypes(ctx), diags)
	maliciousFileProtection := b.MaliciousFileProtection
	if maliciousFileProtection == nil && sent != nil {
		maliciousFileProtection = sent.MaliciousFileProtection
	}
	var maliciousFileProtectionSent *accessDataMaliciousFileProtectionBody
	if sent != nil {
		maliciousFileProtectionSent = sent.MaliciousFileProtection
	}
	maliciousFileProtectionValue := accessDataMaliciousFileProtectionToState(ctx, maliciousFileProtectionSent, maliciousFileProtection, gen.MaliciousFileProtectionValue{}.AttributeTypes(ctx), diags)
	microphone := b.Microphone
	if microphone == nil && sent != nil {
		microphone = sent.Microphone
	}
	var microphoneSent *accessDataMicrophoneBody
	if sent != nil {
		microphoneSent = sent.Microphone
	}
	microphoneValue := accessDataMicrophoneToState(microphoneSent, microphone, gen.MicrophoneValue{}.AttributeTypes(ctx), diags)
	printField := b.Print
	if printField == nil && sent != nil {
		printField = sent.Print
	}
	var printSent *accessDataPrintBody
	if sent != nil {
		printSent = sent.Print
	}
	printValue := accessDataPrintToState(ctx, printSent, printField, gen.PrintValue{}.AttributeTypes(ctx), diags)
	readOnlyWebpage := b.ReadOnlyWebpage
	if readOnlyWebpage == nil && sent != nil {
		readOnlyWebpage = sent.ReadOnlyWebpage
	}
	var readOnlyWebpageSent *accessDataReadOnlyWebpageBody
	if sent != nil {
		readOnlyWebpageSent = sent.ReadOnlyWebpage
	}
	readOnlyWebpageValue := accessDataReadOnlyWebpageToState(ctx, readOnlyWebpageSent, readOnlyWebpage, gen.ReadOnlyWebpageValue{}.AttributeTypes(ctx), diags)
	screenshot := b.Screenshot
	if screenshot == nil && sent != nil {
		screenshot = sent.Screenshot
	}
	var screenshotSent *accessDataScreenshotBody
	if sent != nil {
		screenshotSent = sent.Screenshot
	}
	screenshotValue := accessDataScreenshotToState(ctx, screenshotSent, screenshot, gen.ScreenshotValue{}.AttributeTypes(ctx), diags)
	shareWithAiAssistant := b.ShareWithAiAssistant
	if shareWithAiAssistant == nil && sent != nil {
		shareWithAiAssistant = sent.ShareWithAiAssistant
	}
	var shareWithAiAssistantSent *accessDataShareWithAiAssistantBody
	if sent != nil {
		shareWithAiAssistantSent = sent.ShareWithAiAssistant
	}
	shareWithAiAssistantValue := accessDataShareWithAiAssistantToState(shareWithAiAssistantSent, shareWithAiAssistant, gen.ShareWithAiAssistantValue{}.AttributeTypes(ctx), diags)
	typingGuard := b.TypingGuard
	if typingGuard == nil && sent != nil {
		typingGuard = sent.TypingGuard
	}
	var typingGuardSent *accessDataTypingGuardBody
	if sent != nil {
		typingGuardSent = sent.TypingGuard
	}
	typingGuardValue := accessDataTypingGuardToState(ctx, typingGuardSent, typingGuard, gen.TypingGuardValue{}.AttributeTypes(ctx), diags)
	userAgent := b.UserAgent
	if userAgent == nil && sent != nil {
		userAgent = sent.UserAgent
	}
	var userAgentSent *accessDataUserAgentBody
	if sent != nil {
		userAgentSent = sent.UserAgent
	}
	userAgentValue := accessDataUserAgentToState(userAgentSent, userAgent, gen.UserAgentValue{}.AttributeTypes(ctx), diags)
	webUserInteraction := b.WebUserInteraction
	if webUserInteraction == nil && sent != nil {
		webUserInteraction = sent.WebUserInteraction
	}
	var webUserInteractionSent *accessDataWebUserInteractionBody
	if sent != nil {
		webUserInteractionSent = sent.WebUserInteraction
	}
	webUserInteractionValue := accessDataWebUserInteractionToState(ctx, webUserInteractionSent, webUserInteraction, gen.WebUserInteractionValue{}.AttributeTypes(ctx), diags)
	webpageDataMasking := b.WebpageDataMasking
	if webpageDataMasking == nil && sent != nil {
		webpageDataMasking = sent.WebpageDataMasking
	}
	var webpageDataMaskingSent *accessDataWebpageDataMaskingBody
	if sent != nil {
		webpageDataMaskingSent = sent.WebpageDataMasking
	}
	webpageDataMaskingValue := accessDataWebpageDataMaskingToState(ctx, webpageDataMaskingSent, webpageDataMasking, gen.WebpageDataMaskingValue{}.AttributeTypes(ctx), diags)
	webpageWatermarking := b.WebpageWatermarking
	if webpageWatermarking == nil && sent != nil {
		webpageWatermarking = sent.WebpageWatermarking
	}
	var webpageWatermarkingSent *accessDataWebpageWatermarkingBody
	if sent != nil {
		webpageWatermarkingSent = sent.WebpageWatermarking
	}
	webpageWatermarkingValue := accessDataWebpageWatermarkingToState(ctx, webpageWatermarkingSent, webpageWatermarking, gen.WebpageWatermarkingValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"bypass_dlp_profile_validation": bypassDlpProfileValidationValue,
		"camera":                        cameraValue,
		"clipboard":                     clipboardValue,
		"custom_http_header":            customHttpHeaderValue,
		"developer_tools_on_web_pages":  developerToolsOnWebPagesValue,
		"dlp_profile":                   dlpProfileValue,
		"dlp_profile_id":                dlpProfileIdValue,
		"file_protection":               fileProtectionValue,
		"gen_aiprompt":                  genAipromptValue,
		"live_page_scanning":            livePageScanningValue,
		"malicious_file_protection":     maliciousFileProtectionValue,
		"microphone":                    microphoneValue,
		"print":                         printValue,
		"read_only_webpage":             readOnlyWebpageValue,
		"screenshot":                    screenshotValue,
		"share_with_ai_assistant":       shareWithAiAssistantValue,
		"typing_guard":                  typingGuardValue,
		"user_agent":                    userAgentValue,
		"web_user_interaction":          webUserInteractionValue,
		"webpage_data_masking":          webpageDataMaskingValue,
		"webpage_watermarking":          webpageWatermarkingValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------ external_link_____________

type accessDataExternalLink_____________Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink_____________Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink_____________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink_____________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink_____________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink_____________Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink_____________ToState(sent, got *accessDataExternalLink_____________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------- custom_dialog_text____________

type accessDataCustomDialogText____________Plan struct {
	Description               types.String          `tfsdk:"description"`
	ExternalLink_____________ basetypes.ObjectValue `tfsdk:"external_link"`
	Title                     types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText____________Body struct {
	Description               *string                                  `json:"description,omitempty"`
	ExternalLink_____________ *accessDataExternalLink_____________Body `json:"externalLink,omitempty"`
	Title                     string                                   `json:"title"`
}

func accessDataCustomDialogText____________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText____________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText____________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText____________Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink_____________.IsNull() && !p.ExternalLink_____________.IsUnknown() {
		b.ExternalLink_____________ = accessDataExternalLink_____________ToBody(ctx, p.ExternalLink_____________, diags)
	}
	return b
}

func accessDataCustomDialogText____________ToState(ctx context.Context, sent, got *accessDataCustomDialogText____________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink_____________
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink_____________
	}
	var externalLinkSent *accessDataExternalLink_____________Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink_____________
	}
	externalLinkValue := accessDataExternalLink_____________ToState(externalLinkSent, externalLink, gen.ExternalLink_____________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------- user_prompt__________

type accessDataUserPrompt__________Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt__________Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt__________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt__________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt__________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt__________Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt__________ToState(sent, got *accessDataUserPrompt__________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- form_login

type accessDataFormLoginPlan struct {
	AccountProtection            types.Bool            `tfsdk:"account_protection"`
	Action                       types.String          `tfsdk:"action"`
	CustomDialogText____________ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	Domains                      types.List            `tfsdk:"domains"`
	MfaRequired                  types.Bool            `tfsdk:"mfa_required"`
	SharedAccountProtection      types.Bool            `tfsdk:"shared_account_protection"`
	UserPrompt__________         basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataFormLoginBody struct {
	AccountProtection            *bool                                       `json:"accountProtection,omitempty"`
	Action                       string                                      `json:"action"`
	CustomDialogText____________ *accessDataCustomDialogText____________Body `json:"customDialogText,omitempty"`
	Domains                      []string                                    `json:"domains,omitempty"`
	MfaRequired                  *bool                                       `json:"mfaRequired,omitempty"`
	SharedAccountProtection      *bool                                       `json:"sharedAccountProtection,omitempty"`
	UserPrompt__________         *accessDataUserPrompt__________Body         `json:"userPrompt,omitempty"`
}

func accessDataFormLoginToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataFormLoginBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataFormLoginPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataFormLoginBody{Action: p.Action.ValueString()}
	if !p.AccountProtection.IsNull() && !p.AccountProtection.IsUnknown() {
		v := p.AccountProtection.ValueBool()
		b.AccountProtection = &v
	}
	if !p.CustomDialogText____________.IsNull() && !p.CustomDialogText____________.IsUnknown() {
		b.CustomDialogText____________ = accessDataCustomDialogText____________ToBody(ctx, p.CustomDialogText____________, diags)
	}
	if !p.Domains.IsNull() && !p.Domains.IsUnknown() {
		diags.Append(p.Domains.ElementsAs(ctx, &b.Domains, false)...)
	}
	if !p.MfaRequired.IsNull() && !p.MfaRequired.IsUnknown() {
		v := p.MfaRequired.ValueBool()
		b.MfaRequired = &v
	}
	if !p.SharedAccountProtection.IsNull() && !p.SharedAccountProtection.IsUnknown() {
		v := p.SharedAccountProtection.ValueBool()
		b.SharedAccountProtection = &v
	}
	if !p.UserPrompt__________.IsNull() && !p.UserPrompt__________.IsUnknown() {
		b.UserPrompt__________ = accessDataUserPrompt__________ToBody(ctx, p.UserPrompt__________, diags)
	}
	return b
}

func accessDataFormLoginToState(ctx context.Context, sent, got *accessDataFormLoginBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	accountProtection := b.AccountProtection
	if accountProtection == nil && sent != nil {
		accountProtection = sent.AccountProtection
	}
	accountProtectionValue := types.BoolNull()
	if accountProtection != nil {
		accountProtectionValue = types.BoolValue(*accountProtection)
	}
	customDialogText := b.CustomDialogText____________
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText____________
	}
	var customDialogTextSent *accessDataCustomDialogText____________Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText____________
	}
	customDialogTextValue := accessDataCustomDialogText____________ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText____________Value{}.AttributeTypes(ctx), diags)
	domains := b.Domains
	if domains == nil && sent != nil {
		domains = sent.Domains
	}
	mfaRequired := b.MfaRequired
	if mfaRequired == nil && sent != nil {
		mfaRequired = sent.MfaRequired
	}
	mfaRequiredValue := types.BoolNull()
	if mfaRequired != nil {
		mfaRequiredValue = types.BoolValue(*mfaRequired)
	}
	sharedAccountProtection := b.SharedAccountProtection
	if sharedAccountProtection == nil && sent != nil {
		sharedAccountProtection = sent.SharedAccountProtection
	}
	sharedAccountProtectionValue := types.BoolNull()
	if sharedAccountProtection != nil {
		sharedAccountProtectionValue = types.BoolValue(*sharedAccountProtection)
	}
	userPrompt := b.UserPrompt__________
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt__________
	}
	var userPromptSent *accessDataUserPrompt__________Body
	if sent != nil {
		userPromptSent = sent.UserPrompt__________
	}
	userPromptValue := accessDataUserPrompt__________ToState(userPromptSent, userPrompt, gen.UserPrompt__________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"account_protection":        accountProtectionValue,
		"action":                    types.StringValue(b.Action),
		"custom_dialog_text":        customDialogTextValue,
		"domains":                   stringsToState(domains, diags),
		"mfa_required":              mfaRequiredValue,
		"shared_account_protection": sharedAccountProtectionValue,
		"user_prompt":               userPromptValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------- external_link______________

type accessDataExternalLink______________Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink______________Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink______________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink______________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink______________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink______________Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink______________ToState(sent, got *accessDataExternalLink______________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------- custom_dialog_text_____________

type accessDataCustomDialogText_____________Plan struct {
	Description                types.String          `tfsdk:"description"`
	ExternalLink______________ basetypes.ObjectValue `tfsdk:"external_link"`
	Title                      types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText_____________Body struct {
	Description                *string                                   `json:"description,omitempty"`
	ExternalLink______________ *accessDataExternalLink______________Body `json:"externalLink,omitempty"`
	Title                      string                                    `json:"title"`
}

func accessDataCustomDialogText_____________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText_____________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText_____________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText_____________Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink______________.IsNull() && !p.ExternalLink______________.IsUnknown() {
		b.ExternalLink______________ = accessDataExternalLink______________ToBody(ctx, p.ExternalLink______________, diags)
	}
	return b
}

func accessDataCustomDialogText_____________ToState(ctx context.Context, sent, got *accessDataCustomDialogText_____________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink______________
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink______________
	}
	var externalLinkSent *accessDataExternalLink______________Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink______________
	}
	externalLinkValue := accessDataExternalLink______________ToState(externalLinkSent, externalLink, gen.ExternalLink______________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------- user_prompt___________

type accessDataUserPrompt___________Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt___________Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt___________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt___________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt___________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt___________Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt___________ToState(sent, got *accessDataUserPrompt___________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------- idp_login

type accessDataIdpLoginPlan struct {
	Action                        types.String          `tfsdk:"action"`
	CustomDialogText_____________ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	Providers                     types.List            `tfsdk:"providers"`
	UserPrompt___________         basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataIdpLoginBody struct {
	Action                        string                                       `json:"action"`
	CustomDialogText_____________ *accessDataCustomDialogText_____________Body `json:"customDialogText,omitempty"`
	Providers                     []string                                     `json:"providers,omitempty"`
	UserPrompt___________         *accessDataUserPrompt___________Body         `json:"userPrompt,omitempty"`
}

func accessDataIdpLoginToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataIdpLoginBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataIdpLoginPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataIdpLoginBody{Action: p.Action.ValueString()}
	if !p.CustomDialogText_____________.IsNull() && !p.CustomDialogText_____________.IsUnknown() {
		b.CustomDialogText_____________ = accessDataCustomDialogText_____________ToBody(ctx, p.CustomDialogText_____________, diags)
	}
	if !p.Providers.IsNull() && !p.Providers.IsUnknown() {
		diags.Append(p.Providers.ElementsAs(ctx, &b.Providers, false)...)
	}
	if !p.UserPrompt___________.IsNull() && !p.UserPrompt___________.IsUnknown() {
		b.UserPrompt___________ = accessDataUserPrompt___________ToBody(ctx, p.UserPrompt___________, diags)
	}
	return b
}

func accessDataIdpLoginToState(ctx context.Context, sent, got *accessDataIdpLoginBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customDialogText := b.CustomDialogText_____________
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText_____________
	}
	var customDialogTextSent *accessDataCustomDialogText_____________Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText_____________
	}
	customDialogTextValue := accessDataCustomDialogText_____________ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText_____________Value{}.AttributeTypes(ctx), diags)
	providers := b.Providers
	if providers == nil && sent != nil {
		providers = sent.Providers
	}
	userPrompt := b.UserPrompt___________
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt___________
	}
	var userPromptSent *accessDataUserPrompt___________Body
	if sent != nil {
		userPromptSent = sent.UserPrompt___________
	}
	userPromptValue := accessDataUserPrompt___________ToState(userPromptSent, userPrompt, gen.UserPrompt___________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             types.StringValue(b.Action),
		"custom_dialog_text": customDialogTextValue,
		"providers":          stringsToState(providers, diags),
		"user_prompt":        userPromptValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------- external_link_______________

type accessDataExternalLink_______________Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink_______________Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink_______________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink_______________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink_______________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink_______________Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink_______________ToState(sent, got *accessDataExternalLink_______________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------ custom_dialog_text______________

type accessDataCustomDialogText______________Plan struct {
	Description                 types.String          `tfsdk:"description"`
	ExternalLink_______________ basetypes.ObjectValue `tfsdk:"external_link"`
	Title                       types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText______________Body struct {
	Description                 *string                                    `json:"description,omitempty"`
	ExternalLink_______________ *accessDataExternalLink_______________Body `json:"externalLink,omitempty"`
	Title                       string                                     `json:"title"`
}

func accessDataCustomDialogText______________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText______________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText______________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText______________Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink_______________.IsNull() && !p.ExternalLink_______________.IsUnknown() {
		b.ExternalLink_______________ = accessDataExternalLink_______________ToBody(ctx, p.ExternalLink_______________, diags)
	}
	return b
}

func accessDataCustomDialogText______________ToState(ctx context.Context, sent, got *accessDataCustomDialogText______________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink_______________
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink_______________
	}
	var externalLinkSent *accessDataExternalLink_______________Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink_______________
	}
	externalLinkValue := accessDataExternalLink_______________ToState(externalLinkSent, externalLink, gen.ExternalLink_______________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------- user_prompt____________

type accessDataUserPrompt____________Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt____________Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt____________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt____________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt____________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt____________Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt____________ToState(sent, got *accessDataUserPrompt____________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- passkey_login

type accessDataPasskeyLoginPlan struct {
	Action                         types.String          `tfsdk:"action"`
	CustomDialogText______________ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	MfaRequired                    types.Bool            `tfsdk:"mfa_required"`
	UserPrompt____________         basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataPasskeyLoginBody struct {
	Action                         string                                        `json:"action"`
	CustomDialogText______________ *accessDataCustomDialogText______________Body `json:"customDialogText,omitempty"`
	MfaRequired                    *bool                                         `json:"mfaRequired,omitempty"`
	UserPrompt____________         *accessDataUserPrompt____________Body         `json:"userPrompt,omitempty"`
}

func accessDataPasskeyLoginToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataPasskeyLoginBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataPasskeyLoginPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataPasskeyLoginBody{Action: p.Action.ValueString()}
	if !p.CustomDialogText______________.IsNull() && !p.CustomDialogText______________.IsUnknown() {
		b.CustomDialogText______________ = accessDataCustomDialogText______________ToBody(ctx, p.CustomDialogText______________, diags)
	}
	if !p.MfaRequired.IsNull() && !p.MfaRequired.IsUnknown() {
		v := p.MfaRequired.ValueBool()
		b.MfaRequired = &v
	}
	if !p.UserPrompt____________.IsNull() && !p.UserPrompt____________.IsUnknown() {
		b.UserPrompt____________ = accessDataUserPrompt____________ToBody(ctx, p.UserPrompt____________, diags)
	}
	return b
}

func accessDataPasskeyLoginToState(ctx context.Context, sent, got *accessDataPasskeyLoginBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customDialogText := b.CustomDialogText______________
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText______________
	}
	var customDialogTextSent *accessDataCustomDialogText______________Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText______________
	}
	customDialogTextValue := accessDataCustomDialogText______________ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText______________Value{}.AttributeTypes(ctx), diags)
	mfaRequired := b.MfaRequired
	if mfaRequired == nil && sent != nil {
		mfaRequired = sent.MfaRequired
	}
	mfaRequiredValue := types.BoolNull()
	if mfaRequired != nil {
		mfaRequiredValue = types.BoolValue(*mfaRequired)
	}
	userPrompt := b.UserPrompt____________
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt____________
	}
	var userPromptSent *accessDataUserPrompt____________Body
	if sent != nil {
		userPromptSent = sent.UserPrompt____________
	}
	userPromptValue := accessDataUserPrompt____________ToState(userPromptSent, userPrompt, gen.UserPrompt____________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":             types.StringValue(b.Action),
		"custom_dialog_text": customDialogTextValue,
		"mfa_required":       mfaRequiredValue,
		"user_prompt":        userPromptValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------- external_link________________

type accessDataExternalLink________________Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type accessDataExternalLink________________Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func accessDataExternalLink________________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataExternalLink________________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataExternalLink________________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataExternalLink________________Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func accessDataExternalLink________________ToState(sent, got *accessDataExternalLink________________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"label": types.StringValue(b.Label),
		"url":   types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------- custom_dialog_text_______________

type accessDataCustomDialogText_______________Plan struct {
	Description                  types.String          `tfsdk:"description"`
	ExternalLink________________ basetypes.ObjectValue `tfsdk:"external_link"`
	Title                        types.String          `tfsdk:"title"`
}

type accessDataCustomDialogText_______________Body struct {
	Description                  *string                                     `json:"description,omitempty"`
	ExternalLink________________ *accessDataExternalLink________________Body `json:"externalLink,omitempty"`
	Title                        string                                      `json:"title"`
}

func accessDataCustomDialogText_______________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataCustomDialogText_______________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataCustomDialogText_______________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataCustomDialogText_______________Body{Title: p.Title.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.ExternalLink________________.IsNull() && !p.ExternalLink________________.IsUnknown() {
		b.ExternalLink________________ = accessDataExternalLink________________ToBody(ctx, p.ExternalLink________________, diags)
	}
	return b
}

func accessDataCustomDialogText_______________ToState(ctx context.Context, sent, got *accessDataCustomDialogText_______________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	description := b.Description
	if description == nil && sent != nil {
		description = sent.Description
	}
	descriptionValue := types.StringNull()
	if description != nil {
		descriptionValue = types.StringValue(*description)
	}
	externalLink := b.ExternalLink________________
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink________________
	}
	var externalLinkSent *accessDataExternalLink________________Body
	if sent != nil {
		externalLinkSent = sent.ExternalLink________________
	}
	externalLinkValue := accessDataExternalLink________________ToState(externalLinkSent, externalLink, gen.ExternalLink________________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":   descriptionValue,
		"external_link": externalLinkValue,
		"title":         types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------- user_prompt_____________

type accessDataUserPrompt_____________Plan struct {
	DurationMinutes types.String `tfsdk:"duration_minutes"`
	Mode            types.String `tfsdk:"mode"`
}

type accessDataUserPrompt_____________Body struct {
	DurationMinutes *string `json:"durationMinutes,omitempty"`
	Mode            string  `json:"mode"`
}

func accessDataUserPrompt_____________ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataUserPrompt_____________Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataUserPrompt_____________Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataUserPrompt_____________Body{Mode: p.Mode.ValueString()}
	if !p.DurationMinutes.IsNull() && !p.DurationMinutes.IsUnknown() {
		v := p.DurationMinutes.ValueString()
		b.DurationMinutes = &v
	}
	return b
}

func accessDataUserPrompt_____________ToState(sent, got *accessDataUserPrompt_____________Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationMinutes := b.DurationMinutes
	if durationMinutes == nil && sent != nil {
		durationMinutes = sent.DurationMinutes
	}
	durationMinutesValue := types.StringNull()
	if durationMinutes != nil {
		durationMinutesValue = types.StringValue(*durationMinutes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_minutes": durationMinutesValue,
		"mode":             types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- social_login

type accessDataSocialLoginPlan struct {
	Action                          types.String          `tfsdk:"action"`
	CustomDialogText_______________ basetypes.ObjectValue `tfsdk:"custom_dialog_text"`
	GoogleAllowedDomains            types.List            `tfsdk:"google_allowed_domains"`
	MfaRequired                     types.Bool            `tfsdk:"mfa_required"`
	Providers                       types.List            `tfsdk:"providers"`
	UserPrompt_____________         basetypes.ObjectValue `tfsdk:"user_prompt"`
}

type accessDataSocialLoginBody struct {
	Action                          string                                         `json:"action"`
	CustomDialogText_______________ *accessDataCustomDialogText_______________Body `json:"customDialogText,omitempty"`
	GoogleAllowedDomains            []string                                       `json:"googleAllowedDomains,omitempty"`
	MfaRequired                     *bool                                          `json:"mfaRequired,omitempty"`
	Providers                       []string                                       `json:"providers,omitempty"`
	UserPrompt_____________         *accessDataUserPrompt_____________Body         `json:"userPrompt,omitempty"`
}

func accessDataSocialLoginToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataSocialLoginBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataSocialLoginPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataSocialLoginBody{Action: p.Action.ValueString()}
	if !p.CustomDialogText_______________.IsNull() && !p.CustomDialogText_______________.IsUnknown() {
		b.CustomDialogText_______________ = accessDataCustomDialogText_______________ToBody(ctx, p.CustomDialogText_______________, diags)
	}
	if !p.GoogleAllowedDomains.IsNull() && !p.GoogleAllowedDomains.IsUnknown() {
		diags.Append(p.GoogleAllowedDomains.ElementsAs(ctx, &b.GoogleAllowedDomains, false)...)
	}
	if !p.MfaRequired.IsNull() && !p.MfaRequired.IsUnknown() {
		v := p.MfaRequired.ValueBool()
		b.MfaRequired = &v
	}
	if !p.Providers.IsNull() && !p.Providers.IsUnknown() {
		diags.Append(p.Providers.ElementsAs(ctx, &b.Providers, false)...)
	}
	if !p.UserPrompt_____________.IsNull() && !p.UserPrompt_____________.IsUnknown() {
		b.UserPrompt_____________ = accessDataUserPrompt_____________ToBody(ctx, p.UserPrompt_____________, diags)
	}
	return b
}

func accessDataSocialLoginToState(ctx context.Context, sent, got *accessDataSocialLoginBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customDialogText := b.CustomDialogText_______________
	if customDialogText == nil && sent != nil {
		customDialogText = sent.CustomDialogText_______________
	}
	var customDialogTextSent *accessDataCustomDialogText_______________Body
	if sent != nil {
		customDialogTextSent = sent.CustomDialogText_______________
	}
	customDialogTextValue := accessDataCustomDialogText_______________ToState(ctx, customDialogTextSent, customDialogText, gen.CustomDialogText_______________Value{}.AttributeTypes(ctx), diags)
	googleAllowedDomains := b.GoogleAllowedDomains
	if googleAllowedDomains == nil && sent != nil {
		googleAllowedDomains = sent.GoogleAllowedDomains
	}
	mfaRequired := b.MfaRequired
	if mfaRequired == nil && sent != nil {
		mfaRequired = sent.MfaRequired
	}
	mfaRequiredValue := types.BoolNull()
	if mfaRequired != nil {
		mfaRequiredValue = types.BoolValue(*mfaRequired)
	}
	providers := b.Providers
	if providers == nil && sent != nil {
		providers = sent.Providers
	}
	userPrompt := b.UserPrompt_____________
	if userPrompt == nil && sent != nil {
		userPrompt = sent.UserPrompt_____________
	}
	var userPromptSent *accessDataUserPrompt_____________Body
	if sent != nil {
		userPromptSent = sent.UserPrompt_____________
	}
	userPromptValue := accessDataUserPrompt_____________ToState(userPromptSent, userPrompt, gen.UserPrompt_____________Value{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                 types.StringValue(b.Action),
		"custom_dialog_text":     customDialogTextValue,
		"google_allowed_domains": stringsToState(googleAllowedDomains, diags),
		"mfa_required":           mfaRequiredValue,
		"providers":              stringsToState(providers, diags),
		"user_prompt":            userPromptValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------ login_controls

type accessDataLoginControlsPlan struct {
	FormLogin    basetypes.ObjectValue `tfsdk:"form_login"`
	IdpLogin     basetypes.ObjectValue `tfsdk:"idp_login"`
	PasskeyLogin basetypes.ObjectValue `tfsdk:"passkey_login"`
	SocialLogin  basetypes.ObjectValue `tfsdk:"social_login"`
}

type accessDataLoginControlsBody struct {
	FormLogin    *accessDataFormLoginBody    `json:"formLogin,omitempty"`
	IdpLogin     *accessDataIdpLoginBody     `json:"idpLogin,omitempty"`
	PasskeyLogin *accessDataPasskeyLoginBody `json:"passkeyLogin,omitempty"`
	SocialLogin  *accessDataSocialLoginBody  `json:"socialLogin,omitempty"`
}

func accessDataLoginControlsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataLoginControlsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataLoginControlsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataLoginControlsBody{}
	if !p.FormLogin.IsNull() && !p.FormLogin.IsUnknown() {
		b.FormLogin = accessDataFormLoginToBody(ctx, p.FormLogin, diags)
	}
	if !p.IdpLogin.IsNull() && !p.IdpLogin.IsUnknown() {
		b.IdpLogin = accessDataIdpLoginToBody(ctx, p.IdpLogin, diags)
	}
	if !p.PasskeyLogin.IsNull() && !p.PasskeyLogin.IsUnknown() {
		b.PasskeyLogin = accessDataPasskeyLoginToBody(ctx, p.PasskeyLogin, diags)
	}
	if !p.SocialLogin.IsNull() && !p.SocialLogin.IsUnknown() {
		b.SocialLogin = accessDataSocialLoginToBody(ctx, p.SocialLogin, diags)
	}
	return b
}

func accessDataLoginControlsToState(ctx context.Context, sent, got *accessDataLoginControlsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	formLogin := b.FormLogin
	if formLogin == nil && sent != nil {
		formLogin = sent.FormLogin
	}
	var formLoginSent *accessDataFormLoginBody
	if sent != nil {
		formLoginSent = sent.FormLogin
	}
	formLoginValue := accessDataFormLoginToState(ctx, formLoginSent, formLogin, gen.FormLoginValue{}.AttributeTypes(ctx), diags)
	idpLogin := b.IdpLogin
	if idpLogin == nil && sent != nil {
		idpLogin = sent.IdpLogin
	}
	var idpLoginSent *accessDataIdpLoginBody
	if sent != nil {
		idpLoginSent = sent.IdpLogin
	}
	idpLoginValue := accessDataIdpLoginToState(ctx, idpLoginSent, idpLogin, gen.IdpLoginValue{}.AttributeTypes(ctx), diags)
	passkeyLogin := b.PasskeyLogin
	if passkeyLogin == nil && sent != nil {
		passkeyLogin = sent.PasskeyLogin
	}
	var passkeyLoginSent *accessDataPasskeyLoginBody
	if sent != nil {
		passkeyLoginSent = sent.PasskeyLogin
	}
	passkeyLoginValue := accessDataPasskeyLoginToState(ctx, passkeyLoginSent, passkeyLogin, gen.PasskeyLoginValue{}.AttributeTypes(ctx), diags)
	socialLogin := b.SocialLogin
	if socialLogin == nil && sent != nil {
		socialLogin = sent.SocialLogin
	}
	var socialLoginSent *accessDataSocialLoginBody
	if sent != nil {
		socialLoginSent = sent.SocialLogin
	}
	socialLoginValue := accessDataSocialLoginToState(ctx, socialLoginSent, socialLogin, gen.SocialLoginValue{}.AttributeTypes(ctx), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"form_login":    formLoginValue,
		"idp_login":     idpLoginValue,
		"passkey_login": passkeyLoginValue,
		"social_login":  socialLoginValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ tracking

type accessDataTrackingPlan struct {
	EvidenceType                 types.String `tfsdk:"evidence_type"`
	LogLevel                     types.String `tfsdk:"log_level"`
	SessionRecording             types.Bool   `tfsdk:"session_recording"`
	ShouldLogGenAiPrompt         types.Bool   `tfsdk:"should_log_gen_ai_prompt"`
	ShouldLogQueryParams         types.Bool   `tfsdk:"should_log_query_params"`
	ShouldLogSpaNavigationEvents types.Bool   `tfsdk:"should_log_spa_navigation_events"`
}

type accessDataTrackingBody struct {
	EvidenceType                 *string `json:"evidenceType,omitempty"`
	LogLevel                     string  `json:"logLevel"`
	SessionRecording             *bool   `json:"sessionRecording,omitempty"`
	ShouldLogGenAiPrompt         *bool   `json:"shouldLogGenAiPrompt,omitempty"`
	ShouldLogQueryParams         *bool   `json:"shouldLogQueryParams,omitempty"`
	ShouldLogSpaNavigationEvents *bool   `json:"shouldLogSpaNavigationEvents,omitempty"`
}

func accessDataTrackingToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *accessDataTrackingBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p accessDataTrackingPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &accessDataTrackingBody{LogLevel: p.LogLevel.ValueString()}
	if !p.EvidenceType.IsNull() && !p.EvidenceType.IsUnknown() {
		v := p.EvidenceType.ValueString()
		b.EvidenceType = &v
	}
	if !p.SessionRecording.IsNull() && !p.SessionRecording.IsUnknown() {
		v := p.SessionRecording.ValueBool()
		b.SessionRecording = &v
	}
	if !p.ShouldLogGenAiPrompt.IsNull() && !p.ShouldLogGenAiPrompt.IsUnknown() {
		v := p.ShouldLogGenAiPrompt.ValueBool()
		b.ShouldLogGenAiPrompt = &v
	}
	if !p.ShouldLogQueryParams.IsNull() && !p.ShouldLogQueryParams.IsUnknown() {
		v := p.ShouldLogQueryParams.ValueBool()
		b.ShouldLogQueryParams = &v
	}
	if !p.ShouldLogSpaNavigationEvents.IsNull() && !p.ShouldLogSpaNavigationEvents.IsUnknown() {
		v := p.ShouldLogSpaNavigationEvents.ValueBool()
		b.ShouldLogSpaNavigationEvents = &v
	}
	return b
}

func accessDataTrackingToState(sent, got *accessDataTrackingBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	evidenceType := b.EvidenceType
	if evidenceType == nil && sent != nil {
		evidenceType = sent.EvidenceType
	}
	evidenceTypeValue := types.StringNull()
	if evidenceType != nil {
		evidenceTypeValue = types.StringValue(*evidenceType)
	}
	sessionRecording := b.SessionRecording
	if sessionRecording == nil && sent != nil {
		sessionRecording = sent.SessionRecording
	}
	sessionRecordingValue := types.BoolNull()
	if sessionRecording != nil {
		sessionRecordingValue = types.BoolValue(*sessionRecording)
	}
	shouldLogGenAiPrompt := b.ShouldLogGenAiPrompt
	if shouldLogGenAiPrompt == nil && sent != nil {
		shouldLogGenAiPrompt = sent.ShouldLogGenAiPrompt
	}
	shouldLogGenAiPromptValue := types.BoolNull()
	if shouldLogGenAiPrompt != nil {
		shouldLogGenAiPromptValue = types.BoolValue(*shouldLogGenAiPrompt)
	}
	shouldLogQueryParams := b.ShouldLogQueryParams
	if shouldLogQueryParams == nil && sent != nil {
		shouldLogQueryParams = sent.ShouldLogQueryParams
	}
	shouldLogQueryParamsValue := types.BoolNull()
	if shouldLogQueryParams != nil {
		shouldLogQueryParamsValue = types.BoolValue(*shouldLogQueryParams)
	}
	shouldLogSpaNavigationEvents := b.ShouldLogSpaNavigationEvents
	if shouldLogSpaNavigationEvents == nil && sent != nil {
		shouldLogSpaNavigationEvents = sent.ShouldLogSpaNavigationEvents
	}
	shouldLogSpaNavigationEventsValue := types.BoolNull()
	if shouldLogSpaNavigationEvents != nil {
		shouldLogSpaNavigationEventsValue = types.BoolValue(*shouldLogSpaNavigationEvents)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"evidence_type":                    evidenceTypeValue,
		"log_level":                        types.StringValue(b.LogLevel),
		"session_recording":                sessionRecordingValue,
		"should_log_gen_ai_prompt":         shouldLogGenAiPromptValue,
		"should_log_query_params":          shouldLogQueryParamsValue,
		"should_log_spa_navigation_events": shouldLogSpaNavigationEventsValue,
	})
	diags.Append(d...)
	return v
}
