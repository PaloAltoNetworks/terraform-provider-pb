// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// The customization controls with no further nesting. Conventions follow
// customization_rule_controls.go: <shape>Plan / <shape>Body, <shape>ToBody
// (plan -> payload) and <shape>ToState (payload + response -> state), every field
// written out, API field names spelled in json tags.

// ------------------------------------------------------------ background_image

type customizationBackgroundImagePlan struct {
	BackgroundColor              types.String `tfsdk:"background_color"`
	BackgroundImageFilterColor   types.String `tfsdk:"background_image_filter_color"`
	BackgroundImageFilterMode    types.String `tfsdk:"background_image_filter_mode"`
	BackgroundImageFilterOpacity types.String `tfsdk:"background_image_filter_opacity"`
	BackgroundImageId            types.String `tfsdk:"background_image_id"`
	InvertLogoColor              types.Bool   `tfsdk:"invert_logo_color"`
	Mode                         types.String `tfsdk:"mode"`
	PageMode                     types.String `tfsdk:"page_mode"`
}

type customizationBackgroundImageBody struct {
	BackgroundColor              *string `json:"backgroundColor,omitempty"`
	BackgroundImageFilterColor   *string `json:"backgroundImageFilterColor,omitempty"`
	BackgroundImageFilterMode    *string `json:"backgroundImageFilterMode,omitempty"`
	BackgroundImageFilterOpacity *string `json:"backgroundImageFilterOpacity,omitempty"`
	BackgroundImageId            *string `json:"backgroundImageId,omitempty"`
	InvertLogoColor              *bool   `json:"invertLogoColor,omitempty"`
	Mode                         string  `json:"mode"`
	PageMode                     *string `json:"pageMode,omitempty"`
}

func customizationBackgroundImageToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationBackgroundImageBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationBackgroundImagePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationBackgroundImageBody{Mode: p.Mode.ValueString()}
	if !p.BackgroundColor.IsNull() && !p.BackgroundColor.IsUnknown() {
		v := p.BackgroundColor.ValueString()
		b.BackgroundColor = &v
	}
	if !p.BackgroundImageFilterColor.IsNull() && !p.BackgroundImageFilterColor.IsUnknown() {
		v := p.BackgroundImageFilterColor.ValueString()
		b.BackgroundImageFilterColor = &v
	}
	if !p.BackgroundImageFilterMode.IsNull() && !p.BackgroundImageFilterMode.IsUnknown() {
		v := p.BackgroundImageFilterMode.ValueString()
		b.BackgroundImageFilterMode = &v
	}
	if !p.BackgroundImageFilterOpacity.IsNull() && !p.BackgroundImageFilterOpacity.IsUnknown() {
		v := p.BackgroundImageFilterOpacity.ValueString()
		b.BackgroundImageFilterOpacity = &v
	}
	if !p.BackgroundImageId.IsNull() && !p.BackgroundImageId.IsUnknown() {
		v := p.BackgroundImageId.ValueString()
		b.BackgroundImageId = &v
	}
	if !p.InvertLogoColor.IsNull() && !p.InvertLogoColor.IsUnknown() {
		v := p.InvertLogoColor.ValueBool()
		b.InvertLogoColor = &v
	}
	if !p.PageMode.IsNull() && !p.PageMode.IsUnknown() {
		v := p.PageMode.ValueString()
		b.PageMode = &v
	}
	return b
}

func customizationBackgroundImageToState(sent, got *customizationBackgroundImageBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	backgroundColor := b.BackgroundColor
	if backgroundColor == nil && sent != nil {
		backgroundColor = sent.BackgroundColor
	}
	backgroundColorValue := types.StringNull()
	if backgroundColor != nil {
		backgroundColorValue = types.StringValue(*backgroundColor)
	}
	backgroundImageFilterColor := b.BackgroundImageFilterColor
	if backgroundImageFilterColor == nil && sent != nil {
		backgroundImageFilterColor = sent.BackgroundImageFilterColor
	}
	backgroundImageFilterColorValue := types.StringNull()
	if backgroundImageFilterColor != nil {
		backgroundImageFilterColorValue = types.StringValue(*backgroundImageFilterColor)
	}
	backgroundImageFilterMode := b.BackgroundImageFilterMode
	if backgroundImageFilterMode == nil && sent != nil {
		backgroundImageFilterMode = sent.BackgroundImageFilterMode
	}
	backgroundImageFilterModeValue := types.StringNull()
	if backgroundImageFilterMode != nil {
		backgroundImageFilterModeValue = types.StringValue(*backgroundImageFilterMode)
	}
	backgroundImageFilterOpacity := b.BackgroundImageFilterOpacity
	if backgroundImageFilterOpacity == nil && sent != nil {
		backgroundImageFilterOpacity = sent.BackgroundImageFilterOpacity
	}
	backgroundImageFilterOpacityValue := types.StringNull()
	if backgroundImageFilterOpacity != nil {
		backgroundImageFilterOpacityValue = types.StringValue(*backgroundImageFilterOpacity)
	}
	backgroundImageId := b.BackgroundImageId
	if backgroundImageId == nil && sent != nil {
		backgroundImageId = sent.BackgroundImageId
	}
	backgroundImageIdValue := types.StringNull()
	if backgroundImageId != nil {
		backgroundImageIdValue = types.StringValue(*backgroundImageId)
	}
	invertLogoColor := b.InvertLogoColor
	if invertLogoColor == nil && sent != nil {
		invertLogoColor = sent.InvertLogoColor
	}
	invertLogoColorValue := types.BoolNull()
	if invertLogoColor != nil {
		invertLogoColorValue = types.BoolValue(*invertLogoColor)
	}
	pageMode := b.PageMode
	if pageMode == nil && sent != nil {
		pageMode = sent.PageMode
	}
	pageModeValue := types.StringNull()
	if pageMode != nil {
		pageModeValue = types.StringValue(*pageMode)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"background_color":                backgroundColorValue,
		"background_image_filter_color":   backgroundImageFilterColorValue,
		"background_image_filter_mode":    backgroundImageFilterModeValue,
		"background_image_filter_opacity": backgroundImageFilterOpacityValue,
		"background_image_id":             backgroundImageIdValue,
		"invert_logo_color":               invertLogoColorValue,
		"mode":                            types.StringValue(b.Mode),
		"page_mode":                       pageModeValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- brand_color

type customizationBrandColorPlan struct {
	Color types.String `tfsdk:"color"`
	Mode  types.String `tfsdk:"mode"`
}

type customizationBrandColorBody struct {
	Color *string `json:"color,omitempty"`
	Mode  string  `json:"mode"`
}

func customizationBrandColorToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationBrandColorBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationBrandColorPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationBrandColorBody{Mode: p.Mode.ValueString()}
	if !p.Color.IsNull() && !p.Color.IsUnknown() {
		v := p.Color.ValueString()
		b.Color = &v
	}
	return b
}

func customizationBrandColorToState(sent, got *customizationBrandColorBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	color := b.Color
	if color == nil && sent != nil {
		color = sent.Color
	}
	colorValue := types.StringNull()
	if color != nil {
		colorValue = types.StringValue(*color)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"color": colorValue,
		"mode":  types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- browser_icon

type customizationBrowserIconPlan struct {
	BrowserIconId types.String `tfsdk:"browser_icon_id"`
	Mode          types.String `tfsdk:"mode"`
}

type customizationBrowserIconBody struct {
	BrowserIconId *string `json:"browserIconId,omitempty"`
	Mode          string  `json:"mode"`
}

func customizationBrowserIconToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationBrowserIconBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationBrowserIconPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationBrowserIconBody{Mode: p.Mode.ValueString()}
	if !p.BrowserIconId.IsNull() && !p.BrowserIconId.IsUnknown() {
		v := p.BrowserIconId.ValueString()
		b.BrowserIconId = &v
	}
	return b
}

func customizationBrowserIconToState(sent, got *customizationBrowserIconBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	browserIconId := b.BrowserIconId
	if browserIconId == nil && sent != nil {
		browserIconId = sent.BrowserIconId
	}
	browserIconIdValue := types.StringNull()
	if browserIconId != nil {
		browserIconIdValue = types.StringValue(*browserIconId)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"browser_icon_id": browserIconIdValue,
		"mode":            types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- cached_session_duration

type customizationCachedSessionDurationPlan struct {
	DurationDays types.Int64  `tfsdk:"duration_days"`
	Mode         types.String `tfsdk:"mode"`
}

type customizationCachedSessionDurationBody struct {
	DurationDays *int64 `json:"durationDays,omitempty"`
	Mode         string `json:"mode"`
}

func customizationCachedSessionDurationToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCachedSessionDurationBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCachedSessionDurationPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationCachedSessionDurationBody{Mode: p.Mode.ValueString()}
	if !p.DurationDays.IsNull() && !p.DurationDays.IsUnknown() {
		v := p.DurationDays.ValueInt64()
		b.DurationDays = &v
	}
	return b
}

func customizationCachedSessionDurationToState(sent, got *customizationCachedSessionDurationBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	durationDays := b.DurationDays
	if durationDays == nil && sent != nil {
		durationDays = sent.DurationDays
	}
	durationDaysValue := types.Int64Null()
	if durationDays != nil {
		durationDaysValue = types.Int64Value(*durationDays)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"duration_days": durationDaysValue,
		"mode":          types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- company_logo

type customizationCompanyLogoPlan struct {
	CompanyLogoId types.String `tfsdk:"company_logo_id"`
	Mode          types.String `tfsdk:"mode"`
}

type customizationCompanyLogoBody struct {
	CompanyLogoId *string `json:"companyLogoId,omitempty"`
	Mode          string  `json:"mode"`
}

func customizationCompanyLogoToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCompanyLogoBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCompanyLogoPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationCompanyLogoBody{Mode: p.Mode.ValueString()}
	if !p.CompanyLogoId.IsNull() && !p.CompanyLogoId.IsUnknown() {
		v := p.CompanyLogoId.ValueString()
		b.CompanyLogoId = &v
	}
	return b
}

func customizationCompanyLogoToState(sent, got *customizationCompanyLogoBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	companyLogoId := b.CompanyLogoId
	if companyLogoId == nil && sent != nil {
		companyLogoId = sent.CompanyLogoId
	}
	companyLogoIdValue := types.StringNull()
	if companyLogoId != nil {
		companyLogoIdValue = types.StringValue(*companyLogoId)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"company_logo_id": companyLogoIdValue,
		"mode":            types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- company_name

type customizationCompanyNamePlan struct {
	Mode types.String `tfsdk:"mode"`
	Name types.String `tfsdk:"name"`
}

type customizationCompanyNameBody struct {
	Mode string  `json:"mode"`
	Name *string `json:"name,omitempty"`
}

func customizationCompanyNameToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCompanyNameBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCompanyNamePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationCompanyNameBody{Mode: p.Mode.ValueString()}
	if !p.Name.IsNull() && !p.Name.IsUnknown() {
		v := p.Name.ValueString()
		b.Name = &v
	}
	return b
}

func customizationCompanyNameToState(sent, got *customizationCompanyNameBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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
		"mode": types.StringValue(b.Mode),
		"name": nameValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- custom_browser_preferences

type customizationCustomBrowserPreferencesPlan struct {
	Mode        types.String `tfsdk:"mode"`
	Preferences types.String `tfsdk:"preferences"`
}

type customizationCustomBrowserPreferencesBody struct {
	Mode        string  `json:"mode"`
	Preferences *string `json:"preferences,omitempty"`
}

func customizationCustomBrowserPreferencesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCustomBrowserPreferencesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCustomBrowserPreferencesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationCustomBrowserPreferencesBody{Mode: p.Mode.ValueString()}
	if !p.Preferences.IsNull() && !p.Preferences.IsUnknown() {
		v := p.Preferences.ValueString()
		b.Preferences = &v
	}
	return b
}

func customizationCustomBrowserPreferencesToState(sent, got *customizationCustomBrowserPreferencesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	preferences := b.Preferences
	if preferences == nil && sent != nil {
		preferences = sent.Preferences
	}
	preferencesValue := types.StringNull()
	if preferences != nil {
		preferencesValue = types.StringValue(*preferences)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mode":        types.StringValue(b.Mode),
		"preferences": preferencesValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- custom_http_header

type customizationCustomHttpHeaderPlan struct {
	CustomHeaderName  types.String `tfsdk:"custom_header_name"`
	CustomHeaderValue types.String `tfsdk:"custom_header_value"`
	Mode              types.String `tfsdk:"mode"`
}

type customizationCustomHttpHeaderBody struct {
	CustomHeaderName  *string `json:"customHeaderName,omitempty"`
	CustomHeaderValue *string `json:"customHeaderValue,omitempty"`
	Mode              string  `json:"mode"`
}

func customizationCustomHttpHeaderToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCustomHttpHeaderBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCustomHttpHeaderPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationCustomHttpHeaderBody{Mode: p.Mode.ValueString()}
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

func customizationCustomHttpHeaderToState(sent, got *customizationCustomHttpHeaderBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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

// --------------------------------------------------------------- custom_notice

type customizationCustomNoticePlan struct {
	Action      types.String `tfsdk:"action"`
	Description types.String `tfsdk:"description"`
	Frequency   types.String `tfsdk:"frequency"`
	Title       types.String `tfsdk:"title"`
}

type customizationCustomNoticeBody struct {
	Action      string  `json:"action"`
	Description *string `json:"description,omitempty"`
	Frequency   *string `json:"frequency,omitempty"`
	Title       *string `json:"title,omitempty"`
}

func customizationCustomNoticeToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCustomNoticeBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCustomNoticePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationCustomNoticeBody{Action: p.Action.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.Frequency.IsNull() && !p.Frequency.IsUnknown() {
		v := p.Frequency.ValueString()
		b.Frequency = &v
	}
	if !p.Title.IsNull() && !p.Title.IsUnknown() {
		v := p.Title.ValueString()
		b.Title = &v
	}
	return b
}

func customizationCustomNoticeToState(sent, got *customizationCustomNoticeBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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
	frequency := b.Frequency
	if frequency == nil && sent != nil {
		frequency = sent.Frequency
	}
	frequencyValue := types.StringNull()
	if frequency != nil {
		frequencyValue = types.StringValue(*frequency)
	}
	title := b.Title
	if title == nil && sent != nil {
		title = sent.Title
	}
	titleValue := types.StringNull()
	if title != nil {
		titleValue = types.StringValue(*title)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":      types.StringValue(b.Action),
		"description": descriptionValue,
		"frequency":   frequencyValue,
		"title":       titleValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- custom_profile_preferences

type customizationCustomProfilePreferencesPlan struct {
	Mode        types.String `tfsdk:"mode"`
	Preferences types.String `tfsdk:"preferences"`
}

type customizationCustomProfilePreferencesBody struct {
	Mode        string  `json:"mode"`
	Preferences *string `json:"preferences,omitempty"`
}

func customizationCustomProfilePreferencesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCustomProfilePreferencesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCustomProfilePreferencesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationCustomProfilePreferencesBody{Mode: p.Mode.ValueString()}
	if !p.Preferences.IsNull() && !p.Preferences.IsUnknown() {
		v := p.Preferences.ValueString()
		b.Preferences = &v
	}
	return b
}

func customizationCustomProfilePreferencesToState(sent, got *customizationCustomProfilePreferencesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	preferences := b.Preferences
	if preferences == nil && sent != nil {
		preferences = sent.Preferences
	}
	preferencesValue := types.StringNull()
	if preferences != nil {
		preferencesValue = types.StringValue(*preferences)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mode":        types.StringValue(b.Mode),
		"preferences": preferencesValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------- default_ai_provider

type customizationDefaultAiProviderPlan struct {
	Action   types.String `tfsdk:"action"`
	Provider types.String `tfsdk:"provider"`
}

type customizationDefaultAiProviderBody struct {
	Action   string  `json:"action"`
	Provider *string `json:"provider,omitempty"`
}

func customizationDefaultAiProviderToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationDefaultAiProviderBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationDefaultAiProviderPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationDefaultAiProviderBody{Action: p.Action.ValueString()}
	if !p.Provider.IsNull() && !p.Provider.IsUnknown() {
		v := p.Provider.ValueString()
		b.Provider = &v
	}
	return b
}

func customizationDefaultAiProviderToState(sent, got *customizationDefaultAiProviderBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	provider := b.Provider
	if provider == nil && sent != nil {
		provider = sent.Provider
	}
	providerValue := types.StringNull()
	if provider != nil {
		providerValue = types.StringValue(*provider)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":   types.StringValue(b.Action),
		"provider": providerValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- default_search_provider

type customizationDefaultSearchProviderPlan struct {
	Action       types.String `tfsdk:"action"`
	Provider     types.String `tfsdk:"provider"`
	ProviderName types.String `tfsdk:"provider_name"`
	Recommended  types.Bool   `tfsdk:"recommended"`
	SearchUrl    types.String `tfsdk:"search_url"`
}

type customizationDefaultSearchProviderBody struct {
	Action       string  `json:"action"`
	Provider     *string `json:"provider,omitempty"`
	ProviderName *string `json:"providerName,omitempty"`
	Recommended  *bool   `json:"recommended,omitempty"`
	SearchUrl    *string `json:"searchUrl,omitempty"`
}

func customizationDefaultSearchProviderToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationDefaultSearchProviderBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationDefaultSearchProviderPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationDefaultSearchProviderBody{Action: p.Action.ValueString()}
	if !p.Provider.IsNull() && !p.Provider.IsUnknown() {
		v := p.Provider.ValueString()
		b.Provider = &v
	}
	if !p.ProviderName.IsNull() && !p.ProviderName.IsUnknown() {
		v := p.ProviderName.ValueString()
		b.ProviderName = &v
	}
	if !p.Recommended.IsNull() && !p.Recommended.IsUnknown() {
		v := p.Recommended.ValueBool()
		b.Recommended = &v
	}
	if !p.SearchUrl.IsNull() && !p.SearchUrl.IsUnknown() {
		v := p.SearchUrl.ValueString()
		b.SearchUrl = &v
	}
	return b
}

func customizationDefaultSearchProviderToState(sent, got *customizationDefaultSearchProviderBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	provider := b.Provider
	if provider == nil && sent != nil {
		provider = sent.Provider
	}
	providerValue := types.StringNull()
	if provider != nil {
		providerValue = types.StringValue(*provider)
	}
	providerName := b.ProviderName
	if providerName == nil && sent != nil {
		providerName = sent.ProviderName
	}
	providerNameValue := types.StringNull()
	if providerName != nil {
		providerNameValue = types.StringValue(*providerName)
	}
	recommended := b.Recommended
	if recommended == nil && sent != nil {
		recommended = sent.Recommended
	}
	recommendedValue := types.BoolNull()
	if recommended != nil {
		recommendedValue = types.BoolValue(*recommended)
	}
	searchUrl := b.SearchUrl
	if searchUrl == nil && sent != nil {
		searchUrl = sent.SearchUrl
	}
	searchUrlValue := types.StringNull()
	if searchUrl != nil {
		searchUrlValue = types.StringValue(*searchUrl)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":        types.StringValue(b.Action),
		"provider":      providerValue,
		"provider_name": providerNameValue,
		"recommended":   recommendedValue,
		"search_url":    searchUrlValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------------- home_page

type customizationHomePagePlan struct {
	CustomUrl          types.String `tfsdk:"custom_url"`
	Mode               types.String `tfsdk:"mode"`
	Recommended        types.Bool   `tfsdk:"recommended"`
	ShowHomePageButton types.Bool   `tfsdk:"show_home_page_button"`
}

type customizationHomePageBody struct {
	CustomUrl          *string `json:"customUrl,omitempty"`
	Mode               string  `json:"mode"`
	Recommended        *bool   `json:"recommended,omitempty"`
	ShowHomePageButton *bool   `json:"showHomePageButton,omitempty"`
}

func customizationHomePageToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationHomePageBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationHomePagePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationHomePageBody{Mode: p.Mode.ValueString()}
	if !p.CustomUrl.IsNull() && !p.CustomUrl.IsUnknown() {
		v := p.CustomUrl.ValueString()
		b.CustomUrl = &v
	}
	if !p.Recommended.IsNull() && !p.Recommended.IsUnknown() {
		v := p.Recommended.ValueBool()
		b.Recommended = &v
	}
	if !p.ShowHomePageButton.IsNull() && !p.ShowHomePageButton.IsUnknown() {
		v := p.ShowHomePageButton.ValueBool()
		b.ShowHomePageButton = &v
	}
	return b
}

func customizationHomePageToState(sent, got *customizationHomePageBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customUrl := b.CustomUrl
	if customUrl == nil && sent != nil {
		customUrl = sent.CustomUrl
	}
	customUrlValue := types.StringNull()
	if customUrl != nil {
		customUrlValue = types.StringValue(*customUrl)
	}
	recommended := b.Recommended
	if recommended == nil && sent != nil {
		recommended = sent.Recommended
	}
	recommendedValue := types.BoolNull()
	if recommended != nil {
		recommendedValue = types.BoolValue(*recommended)
	}
	showHomePageButton := b.ShowHomePageButton
	if showHomePageButton == nil && sent != nil {
		showHomePageButton = sent.ShowHomePageButton
	}
	showHomePageButtonValue := types.BoolNull()
	if showHomePageButton != nil {
		showHomePageButtonValue = types.BoolValue(*showHomePageButton)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"custom_url":            customUrlValue,
		"mode":                  types.StringValue(b.Mode),
		"recommended":           recommendedValue,
		"show_home_page_button": showHomePageButtonValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------ identity_provider_synced_shortcuts

type customizationIdentityProviderSyncedShortcutsPlan struct {
	Action            types.String `tfsdk:"action"`
	IdpAppsProviderId types.String `tfsdk:"idp_apps_provider_id"`
	IdpProvider       types.String `tfsdk:"idp_provider"`
}

type customizationIdentityProviderSyncedShortcutsBody struct {
	Action            string  `json:"action"`
	IdpAppsProviderId *string `json:"idpAppsProviderId,omitempty"`
	IdpProvider       *string `json:"idpProvider,omitempty"`
}

func customizationIdentityProviderSyncedShortcutsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationIdentityProviderSyncedShortcutsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationIdentityProviderSyncedShortcutsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationIdentityProviderSyncedShortcutsBody{Action: p.Action.ValueString()}
	if !p.IdpAppsProviderId.IsNull() && !p.IdpAppsProviderId.IsUnknown() {
		v := p.IdpAppsProviderId.ValueString()
		b.IdpAppsProviderId = &v
	}
	if !p.IdpProvider.IsNull() && !p.IdpProvider.IsUnknown() {
		v := p.IdpProvider.ValueString()
		b.IdpProvider = &v
	}
	return b
}

func customizationIdentityProviderSyncedShortcutsToState(sent, got *customizationIdentityProviderSyncedShortcutsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	idpAppsProviderId := b.IdpAppsProviderId
	if idpAppsProviderId == nil && sent != nil {
		idpAppsProviderId = sent.IdpAppsProviderId
	}
	idpAppsProviderIdValue := types.StringNull()
	if idpAppsProviderId != nil {
		idpAppsProviderIdValue = types.StringValue(*idpAppsProviderId)
	}
	idpProvider := b.IdpProvider
	if idpProvider == nil && sent != nil {
		idpProvider = sent.IdpProvider
	}
	idpProviderValue := types.StringNull()
	if idpProvider != nil {
		idpProviderValue = types.StringValue(*idpProvider)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":               types.StringValue(b.Action),
		"idp_apps_provider_id": idpAppsProviderIdValue,
		"idp_provider":         idpProviderValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- new_tab_page

type customizationNewTabPagePlan struct {
	CustomUrl types.String `tfsdk:"custom_url"`
	PageType  types.String `tfsdk:"page_type"`
}

type customizationNewTabPageBody struct {
	CustomUrl *string `json:"customUrl,omitempty"`
	PageType  string  `json:"pageType"`
}

func customizationNewTabPageToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationNewTabPageBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationNewTabPagePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationNewTabPageBody{PageType: p.PageType.ValueString()}
	if !p.CustomUrl.IsNull() && !p.CustomUrl.IsUnknown() {
		v := p.CustomUrl.ValueString()
		b.CustomUrl = &v
	}
	return b
}

func customizationNewTabPageToState(sent, got *customizationNewTabPageBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customUrl := b.CustomUrl
	if customUrl == nil && sent != nil {
		customUrl = sent.CustomUrl
	}
	customUrlValue := types.StringNull()
	if customUrl != nil {
		customUrlValue = types.StringValue(*customUrl)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"custom_url": customUrlValue,
		"page_type":  types.StringValue(b.PageType),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- on_browser_startup

type customizationOnBrowserStartupPlan struct {
	Action      types.String `tfsdk:"action"`
	Recommended types.Bool   `tfsdk:"recommended"`
	UrlsToOpen  types.List   `tfsdk:"urls_to_open"`
}

type customizationOnBrowserStartupBody struct {
	Action      string   `json:"action"`
	Recommended *bool    `json:"recommended,omitempty"`
	UrlsToOpen  []string `json:"urlsToOpen,omitempty"`
}

func customizationOnBrowserStartupToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationOnBrowserStartupBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationOnBrowserStartupPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationOnBrowserStartupBody{Action: p.Action.ValueString()}
	if !p.Recommended.IsNull() && !p.Recommended.IsUnknown() {
		v := p.Recommended.ValueBool()
		b.Recommended = &v
	}
	if !p.UrlsToOpen.IsNull() && !p.UrlsToOpen.IsUnknown() {
		diags.Append(p.UrlsToOpen.ElementsAs(ctx, &b.UrlsToOpen, false)...)
	}
	return b
}

func customizationOnBrowserStartupToState(sent, got *customizationOnBrowserStartupBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	recommended := b.Recommended
	if recommended == nil && sent != nil {
		recommended = sent.Recommended
	}
	recommendedValue := types.BoolNull()
	if recommended != nil {
		recommendedValue = types.BoolValue(*recommended)
	}
	urlsToOpen := b.UrlsToOpen
	if urlsToOpen == nil && sent != nil {
		urlsToOpen = sent.UrlsToOpen
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":       types.StringValue(b.Action),
		"recommended":  recommendedValue,
		"urls_to_open": stringsToState(urlsToOpen, diags),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- profile_sync

type customizationProfileSyncPlan struct {
	Mode      types.String `tfsdk:"mode"`
	SyncMode  types.String `tfsdk:"sync_mode"`
	SyncTypes types.List   `tfsdk:"sync_types"`
}

type customizationProfileSyncBody struct {
	Mode      string   `json:"mode"`
	SyncMode  *string  `json:"syncMode,omitempty"`
	SyncTypes []string `json:"syncTypes,omitempty"`
}

func customizationProfileSyncToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationProfileSyncBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationProfileSyncPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationProfileSyncBody{Mode: p.Mode.ValueString()}
	if !p.SyncMode.IsNull() && !p.SyncMode.IsUnknown() {
		v := p.SyncMode.ValueString()
		b.SyncMode = &v
	}
	if !p.SyncTypes.IsNull() && !p.SyncTypes.IsUnknown() {
		diags.Append(p.SyncTypes.ElementsAs(ctx, &b.SyncTypes, false)...)
	}
	return b
}

func customizationProfileSyncToState(sent, got *customizationProfileSyncBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	syncMode := b.SyncMode
	if syncMode == nil && sent != nil {
		syncMode = sent.SyncMode
	}
	syncModeValue := types.StringNull()
	if syncMode != nil {
		syncModeValue = types.StringValue(*syncMode)
	}
	syncTypes := b.SyncTypes
	if syncTypes == nil && sent != nil {
		syncTypes = sent.SyncTypes
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mode":       types.StringValue(b.Mode),
		"sync_mode":  syncModeValue,
		"sync_types": stringsToState(syncTypes, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------- proxy_auto_configuration_pac_file

type customizationProxyAutoConfigurationPacFilePlan struct {
	Mode      types.String `tfsdk:"mode"`
	PacFileId types.String `tfsdk:"pac_file_id"`
}

type customizationProxyAutoConfigurationPacFileBody struct {
	Mode      string  `json:"mode"`
	PacFileId *string `json:"pacFileId,omitempty"`
}

func customizationProxyAutoConfigurationPacFileToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationProxyAutoConfigurationPacFileBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationProxyAutoConfigurationPacFilePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationProxyAutoConfigurationPacFileBody{Mode: p.Mode.ValueString()}
	if !p.PacFileId.IsNull() && !p.PacFileId.IsUnknown() {
		v := p.PacFileId.ValueString()
		b.PacFileId = &v
	}
	return b
}

func customizationProxyAutoConfigurationPacFileToState(sent, got *customizationProxyAutoConfigurationPacFileBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	pacFileId := b.PacFileId
	if pacFileId == nil && sent != nil {
		pacFileId = sent.PacFileId
	}
	pacFileIdValue := types.StringNull()
	if pacFileId != nil {
		pacFileIdValue = types.StringValue(*pacFileId)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mode":        types.StringValue(b.Mode),
		"pac_file_id": pacFileIdValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- theme_color

type customizationThemeColorPlan struct {
	Color types.String `tfsdk:"color"`
	Mode  types.String `tfsdk:"mode"`
}

type customizationThemeColorBody struct {
	Color *string `json:"color,omitempty"`
	Mode  string  `json:"mode"`
}

func customizationThemeColorToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationThemeColorBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationThemeColorPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationThemeColorBody{Mode: p.Mode.ValueString()}
	if !p.Color.IsNull() && !p.Color.IsUnknown() {
		v := p.Color.ValueString()
		b.Color = &v
	}
	return b
}

func customizationThemeColorToState(sent, got *customizationThemeColorBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	color := b.Color
	if color == nil && sent != nil {
		color = sent.Color
	}
	colorValue := types.StringNull()
	if color != nil {
		colorValue = types.StringValue(*color)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"color": colorValue,
		"mode":  types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------------ user_agent

type customizationUserAgentPlan struct {
	AdditionalComponent types.String `tfsdk:"additional_component"`
	Mode                types.String `tfsdk:"mode"`
}

type customizationUserAgentBody struct {
	AdditionalComponent *string `json:"additionalComponent,omitempty"`
	Mode                string  `json:"mode"`
}

func customizationUserAgentToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationUserAgentBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationUserAgentPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationUserAgentBody{Mode: p.Mode.ValueString()}
	if !p.AdditionalComponent.IsNull() && !p.AdditionalComponent.IsUnknown() {
		v := p.AdditionalComponent.ValueString()
		b.AdditionalComponent = &v
	}
	return b
}

func customizationUserAgentToState(sent, got *customizationUserAgentBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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
