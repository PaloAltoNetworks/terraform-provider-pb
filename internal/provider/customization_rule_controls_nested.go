// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
)

// The customization controls that nest further, and every object type beneath
// them. Conventions follow customization_rule_controls.go; each nested object
// gets its own Plan/Body pair and its own ToBody/ToState, so the conversions stay
// flat even where the schema is five levels deep.

// -------------------------------------------------------------- messages

type customizationMessagesPlan struct {
	Description      types.String `tfsdk:"description"`
	ExternalLink     types.String `tfsdk:"external_link"`
	ExternalLinkName types.String `tfsdk:"external_link_name"`
	Title            types.String `tfsdk:"title"`
}

type customizationMessagesBody struct {
	Description      string  `json:"description"`
	ExternalLink     *string `json:"externalLink,omitempty"`
	ExternalLinkName *string `json:"externalLinkName,omitempty"`
	Title            string  `json:"title"`
}

func customizationMessagesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationMessagesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationMessagesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationMessagesBody{Description: p.Description.ValueString(), Title: p.Title.ValueString()}
	if !p.ExternalLink.IsNull() && !p.ExternalLink.IsUnknown() {
		v := p.ExternalLink.ValueString()
		b.ExternalLink = &v
	}
	if !p.ExternalLinkName.IsNull() && !p.ExternalLinkName.IsUnknown() {
		v := p.ExternalLinkName.ValueString()
		b.ExternalLinkName = &v
	}
	return b
}

func customizationMessagesToState(sent, got *customizationMessagesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	externalLink := b.ExternalLink
	if externalLink == nil && sent != nil {
		externalLink = sent.ExternalLink
	}
	externalLinkValue := types.StringNull()
	if externalLink != nil {
		externalLinkValue = types.StringValue(*externalLink)
	}
	externalLinkName := b.ExternalLinkName
	if externalLinkName == nil && sent != nil {
		externalLinkName = sent.ExternalLinkName
	}
	externalLinkNameValue := types.StringNull()
	if externalLinkName != nil {
		externalLinkNameValue = types.StringValue(*externalLinkName)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description":        types.StringValue(b.Description),
		"external_link":      externalLinkValue,
		"external_link_name": externalLinkNameValue,
		"title":              types.StringValue(b.Title),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- admin_messages

type customizationAdminMessagesPlan struct {
	Messages types.List   `tfsdk:"messages"`
	Mode     types.String `tfsdk:"mode"`
}

type customizationAdminMessagesBody struct {
	Messages []customizationMessagesBody `json:"messages,omitempty"`
	Mode     string                      `json:"mode"`
}

func customizationAdminMessagesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationAdminMessagesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationAdminMessagesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationAdminMessagesBody{Mode: p.Mode.ValueString()}
	if !p.Messages.IsNull() && !p.Messages.IsUnknown() {
		var elems []gen.MessagesValue
		diags.Append(p.Messages.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationMessagesToBody(ctx, obj, diags); c != nil {
				b.Messages = append(b.Messages, *c)
			}
		}
	}
	return b
}

func customizationAdminMessagesToState(ctx context.Context, sent, got *customizationAdminMessagesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	messages := b.Messages
	if messages == nil && sent != nil {
		messages = sent.Messages
	}
	var messagesValueRows []map[string]attr.Value
	if messages != nil {
		var sentMessages []customizationMessagesBody
		if sent != nil {
			sentMessages = sent.Messages
		}
		messagesPaired := pairSent(sentMessages, messages, func(e *customizationMessagesBody) string { return e.Title })
		messagesValueRows = make([]map[string]attr.Value, 0, len(messages))
		for i := range messages {
			ov := customizationMessagesToState(messagesPaired[i], &messages[i], elementTypes(attrTypes, "messages"), diags)
			messagesValueRows = append(messagesValueRows, ov.Attributes())
		}
	}
	messagesValue := objectList(ctx, attrTypes["messages"], messagesValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"messages": messagesValue,
		"mode":     types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- provider_models

type customizationProviderModelsPlan struct {
	ModelIds   types.List   `tfsdk:"model_ids"`
	ProviderId types.String `tfsdk:"provider_id"`
}

type customizationProviderModelsBody struct {
	ModelIds   []string `json:"modelIds"`
	ProviderId string   `json:"providerId"`
}

func customizationProviderModelsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationProviderModelsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationProviderModelsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationProviderModelsBody{ProviderId: p.ProviderId.ValueString()}
	if !p.ModelIds.IsNull() && !p.ModelIds.IsUnknown() {
		diags.Append(p.ModelIds.ElementsAs(ctx, &b.ModelIds, false)...)
	}
	return b
}

func customizationProviderModelsToState(sent, got *customizationProviderModelsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	modelIds := b.ModelIds
	if modelIds == nil && sent != nil {
		modelIds = sent.ModelIds
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"model_ids":   stringsToState(modelIds, diags),
		"provider_id": types.StringValue(b.ProviderId),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------- tracking_content_options

type customizationTrackingContentOptionsPlan struct {
	PromptContent   types.Bool `tfsdk:"prompt_content"`
	ResponseContent types.Bool `tfsdk:"response_content"`
}

type customizationTrackingContentOptionsBody struct {
	PromptContent   *bool `json:"promptContent,omitempty"`
	ResponseContent *bool `json:"responseContent,omitempty"`
}

func customizationTrackingContentOptionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationTrackingContentOptionsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationTrackingContentOptionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationTrackingContentOptionsBody{}
	if !p.PromptContent.IsNull() && !p.PromptContent.IsUnknown() {
		v := p.PromptContent.ValueBool()
		b.PromptContent = &v
	}
	if !p.ResponseContent.IsNull() && !p.ResponseContent.IsUnknown() {
		v := p.ResponseContent.ValueBool()
		b.ResponseContent = &v
	}
	return b
}

func customizationTrackingContentOptionsToState(sent, got *customizationTrackingContentOptionsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	promptContent := b.PromptContent
	if promptContent == nil && sent != nil {
		promptContent = sent.PromptContent
	}
	promptContentValue := types.BoolNull()
	if promptContent != nil {
		promptContentValue = types.BoolValue(*promptContent)
	}
	responseContent := b.ResponseContent
	if responseContent == nil && sent != nil {
		responseContent = sent.ResponseContent
	}
	responseContentValue := types.BoolNull()
	if responseContent != nil {
		responseContentValue = types.BoolValue(*responseContent)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"prompt_content":   promptContentValue,
		"response_content": responseContentValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- ai_assistant

type customizationAiAssistantPlan struct {
	Action                 types.String          `tfsdk:"action"`
	ProviderModels         types.List            `tfsdk:"provider_models"`
	TrackingContentOptions basetypes.ObjectValue `tfsdk:"tracking_content_options"`
	TrackingLevel          types.String          `tfsdk:"tracking_level"`
	WebSearch              types.String          `tfsdk:"web_search"`
}

type customizationAiAssistantBody struct {
	Action                 string                                   `json:"action"`
	ProviderModels         []customizationProviderModelsBody        `json:"providerModels,omitempty"`
	TrackingContentOptions *customizationTrackingContentOptionsBody `json:"trackingContentOptions,omitempty"`
	TrackingLevel          *string                                  `json:"trackingLevel,omitempty"`
	WebSearch              *string                                  `json:"webSearch,omitempty"`
}

func customizationAiAssistantToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationAiAssistantBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationAiAssistantPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationAiAssistantBody{Action: p.Action.ValueString()}
	if !p.ProviderModels.IsNull() && !p.ProviderModels.IsUnknown() {
		var elems []gen.ProviderModelsValue
		diags.Append(p.ProviderModels.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationProviderModelsToBody(ctx, obj, diags); c != nil {
				b.ProviderModels = append(b.ProviderModels, *c)
			}
		}
	}
	if !p.TrackingContentOptions.IsNull() && !p.TrackingContentOptions.IsUnknown() {
		b.TrackingContentOptions = customizationTrackingContentOptionsToBody(ctx, p.TrackingContentOptions, diags)
	}
	if !p.TrackingLevel.IsNull() && !p.TrackingLevel.IsUnknown() {
		v := p.TrackingLevel.ValueString()
		b.TrackingLevel = &v
	}
	if !p.WebSearch.IsNull() && !p.WebSearch.IsUnknown() {
		v := p.WebSearch.ValueString()
		b.WebSearch = &v
	}
	return b
}

func customizationAiAssistantToState(ctx context.Context, sent, got *customizationAiAssistantBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	providerModels := b.ProviderModels
	if providerModels == nil && sent != nil {
		providerModels = sent.ProviderModels
	}
	var providerModelsValueRows []map[string]attr.Value
	if providerModels != nil {
		var sentProviderModels []customizationProviderModelsBody
		if sent != nil {
			sentProviderModels = sent.ProviderModels
		}
		providerModelsPaired := pairSent(sentProviderModels, providerModels, func(e *customizationProviderModelsBody) string { return e.ProviderId })
		providerModelsValueRows = make([]map[string]attr.Value, 0, len(providerModels))
		for i := range providerModels {
			ov := customizationProviderModelsToState(providerModelsPaired[i], &providerModels[i], elementTypes(attrTypes, "provider_models"), diags)
			providerModelsValueRows = append(providerModelsValueRows, ov.Attributes())
		}
	}
	providerModelsValue := objectList(ctx, attrTypes["provider_models"], providerModelsValueRows, diags)
	trackingContentOptions := b.TrackingContentOptions
	if trackingContentOptions == nil && sent != nil {
		trackingContentOptions = sent.TrackingContentOptions
	}
	var trackingContentOptionsSent *customizationTrackingContentOptionsBody
	if sent != nil {
		trackingContentOptionsSent = sent.TrackingContentOptions
	}
	trackingContentOptionsValue := customizationTrackingContentOptionsToState(trackingContentOptionsSent, trackingContentOptions, childTypes(attrTypes, "tracking_content_options"), diags)
	trackingLevel := b.TrackingLevel
	if trackingLevel == nil && sent != nil {
		trackingLevel = sent.TrackingLevel
	}
	trackingLevelValue := types.StringNull()
	if trackingLevel != nil {
		trackingLevelValue = types.StringValue(*trackingLevel)
	}
	webSearch := b.WebSearch
	if webSearch == nil && sent != nil {
		webSearch = sent.WebSearch
	}
	webSearchValue := types.StringNull()
	if webSearch != nil {
		webSearchValue = types.StringValue(*webSearch)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                   types.StringValue(b.Action),
		"provider_models":          providerModelsValue,
		"tracking_content_options": trackingContentOptionsValue,
		"tracking_level":           trackingLevelValue,
		"web_search":               webSearchValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- rules

type customizationRulesPlan struct {
	AllowedOrigins types.List   `tfsdk:"allowed_origins"`
	Protocol       types.String `tfsdk:"protocol"`
}

type customizationRulesBody struct {
	AllowedOrigins []string `json:"allowedOrigins"`
	Protocol       string   `json:"protocol"`
}

func customizationRulesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationRulesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationRulesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationRulesBody{Protocol: p.Protocol.ValueString()}
	if !p.AllowedOrigins.IsNull() && !p.AllowedOrigins.IsUnknown() {
		diags.Append(p.AllowedOrigins.ElementsAs(ctx, &b.AllowedOrigins, false)...)
	}
	return b
}

func customizationRulesToState(sent, got *customizationRulesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	allowedOrigins := b.AllowedOrigins
	if allowedOrigins == nil && sent != nil {
		allowedOrigins = sent.AllowedOrigins
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"allowed_origins": stringsToState(allowedOrigins, diags),
		"protocol":        types.StringValue(b.Protocol),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------- auto_launch_external_applications

type customizationAutoLaunchExternalApplicationsPlan struct {
	Action types.String `tfsdk:"action"`
	Rules  types.List   `tfsdk:"rules"`
}

type customizationAutoLaunchExternalApplicationsBody struct {
	Action string                   `json:"action"`
	Rules  []customizationRulesBody `json:"rules,omitempty"`
}

func customizationAutoLaunchExternalApplicationsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationAutoLaunchExternalApplicationsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationAutoLaunchExternalApplicationsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationAutoLaunchExternalApplicationsBody{Action: p.Action.ValueString()}
	if !p.Rules.IsNull() && !p.Rules.IsUnknown() {
		var elems []gen.RulesValue
		diags.Append(p.Rules.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationRulesToBody(ctx, obj, diags); c != nil {
				b.Rules = append(b.Rules, *c)
			}
		}
	}
	return b
}

func customizationAutoLaunchExternalApplicationsToState(ctx context.Context, sent, got *customizationAutoLaunchExternalApplicationsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	rules := b.Rules
	if rules == nil && sent != nil {
		rules = sent.Rules
	}
	var rulesValueRows []map[string]attr.Value
	if rules != nil {
		var sentRules []customizationRulesBody
		if sent != nil {
			sentRules = sent.Rules
		}
		rulesPaired := pairSent(sentRules, rules, func(e *customizationRulesBody) string { return e.Protocol })
		rulesValueRows = make([]map[string]attr.Value, 0, len(rules))
		for i := range rules {
			ov := customizationRulesToState(rulesPaired[i], &rules[i], elementTypes(attrTypes, "rules"), diags)
			rulesValueRows = append(rulesValueRows, ov.Attributes())
		}
	}
	rulesValue := objectList(ctx, attrTypes["rules"], rulesValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action": types.StringValue(b.Action),
		"rules":  rulesValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- issuer

type customizationIssuerPlan struct {
	CommonName         types.String `tfsdk:"common_name"`
	Location           types.String `tfsdk:"location"`
	Organization       types.String `tfsdk:"organization"`
	OrganizationalUnit types.String `tfsdk:"organizational_unit"`
}

type customizationIssuerBody struct {
	CommonName         *string `json:"commonName,omitempty"`
	Location           *string `json:"location,omitempty"`
	Organization       *string `json:"organization,omitempty"`
	OrganizationalUnit *string `json:"organizationalUnit,omitempty"`
}

func customizationIssuerToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationIssuerBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationIssuerPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationIssuerBody{}
	if !p.CommonName.IsNull() && !p.CommonName.IsUnknown() {
		v := p.CommonName.ValueString()
		b.CommonName = &v
	}
	if !p.Location.IsNull() && !p.Location.IsUnknown() {
		v := p.Location.ValueString()
		b.Location = &v
	}
	if !p.Organization.IsNull() && !p.Organization.IsUnknown() {
		v := p.Organization.ValueString()
		b.Organization = &v
	}
	if !p.OrganizationalUnit.IsNull() && !p.OrganizationalUnit.IsUnknown() {
		v := p.OrganizationalUnit.ValueString()
		b.OrganizationalUnit = &v
	}
	return b
}

func customizationIssuerToState(sent, got *customizationIssuerBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	commonName := b.CommonName
	if commonName == nil && sent != nil {
		commonName = sent.CommonName
	}
	commonNameValue := types.StringNull()
	if commonName != nil {
		commonNameValue = types.StringValue(*commonName)
	}
	location := b.Location
	if location == nil && sent != nil {
		location = sent.Location
	}
	locationValue := types.StringNull()
	if location != nil {
		locationValue = types.StringValue(*location)
	}
	organization := b.Organization
	if organization == nil && sent != nil {
		organization = sent.Organization
	}
	organizationValue := types.StringNull()
	if organization != nil {
		organizationValue = types.StringValue(*organization)
	}
	organizationalUnit := b.OrganizationalUnit
	if organizationalUnit == nil && sent != nil {
		organizationalUnit = sent.OrganizationalUnit
	}
	organizationalUnitValue := types.StringNull()
	if organizationalUnit != nil {
		organizationalUnitValue = types.StringValue(*organizationalUnit)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"common_name":         commonNameValue,
		"location":            locationValue,
		"organization":        organizationValue,
		"organizational_unit": organizationalUnitValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------------- subject

type customizationSubjectPlan struct {
	CommonName         types.String `tfsdk:"common_name"`
	Location           types.String `tfsdk:"location"`
	Organization       types.String `tfsdk:"organization"`
	OrganizationalUnit types.String `tfsdk:"organizational_unit"`
}

type customizationSubjectBody struct {
	CommonName         *string `json:"commonName,omitempty"`
	Location           *string `json:"location,omitempty"`
	Organization       *string `json:"organization,omitempty"`
	OrganizationalUnit *string `json:"organizationalUnit,omitempty"`
}

func customizationSubjectToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationSubjectBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationSubjectPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationSubjectBody{}
	if !p.CommonName.IsNull() && !p.CommonName.IsUnknown() {
		v := p.CommonName.ValueString()
		b.CommonName = &v
	}
	if !p.Location.IsNull() && !p.Location.IsUnknown() {
		v := p.Location.ValueString()
		b.Location = &v
	}
	if !p.Organization.IsNull() && !p.Organization.IsUnknown() {
		v := p.Organization.ValueString()
		b.Organization = &v
	}
	if !p.OrganizationalUnit.IsNull() && !p.OrganizationalUnit.IsUnknown() {
		v := p.OrganizationalUnit.ValueString()
		b.OrganizationalUnit = &v
	}
	return b
}

func customizationSubjectToState(sent, got *customizationSubjectBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	commonName := b.CommonName
	if commonName == nil && sent != nil {
		commonName = sent.CommonName
	}
	commonNameValue := types.StringNull()
	if commonName != nil {
		commonNameValue = types.StringValue(*commonName)
	}
	location := b.Location
	if location == nil && sent != nil {
		location = sent.Location
	}
	locationValue := types.StringNull()
	if location != nil {
		locationValue = types.StringValue(*location)
	}
	organization := b.Organization
	if organization == nil && sent != nil {
		organization = sent.Organization
	}
	organizationValue := types.StringNull()
	if organization != nil {
		organizationValue = types.StringValue(*organization)
	}
	organizationalUnit := b.OrganizationalUnit
	if organizationalUnit == nil && sent != nil {
		organizationalUnit = sent.OrganizationalUnit
	}
	organizationalUnitValue := types.StringNull()
	if organizationalUnit != nil {
		organizationalUnitValue = types.StringValue(*organizationalUnit)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"common_name":         commonNameValue,
		"location":            locationValue,
		"organization":        organizationValue,
		"organizational_unit": organizationalUnitValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- filter

type customizationFilterPlan struct {
	Issuer  basetypes.ObjectValue `tfsdk:"issuer"`
	Subject basetypes.ObjectValue `tfsdk:"subject"`
}

type customizationFilterBody struct {
	Issuer  *customizationIssuerBody  `json:"issuer,omitempty"`
	Subject *customizationSubjectBody `json:"subject,omitempty"`
}

func customizationFilterToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationFilterBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationFilterPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationFilterBody{}
	if !p.Issuer.IsNull() && !p.Issuer.IsUnknown() {
		b.Issuer = customizationIssuerToBody(ctx, p.Issuer, diags)
	}
	if !p.Subject.IsNull() && !p.Subject.IsUnknown() {
		b.Subject = customizationSubjectToBody(ctx, p.Subject, diags)
	}
	return b
}

func customizationFilterToState(sent, got *customizationFilterBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	issuer := b.Issuer
	if issuer == nil && sent != nil {
		issuer = sent.Issuer
	}
	var issuerSent *customizationIssuerBody
	if sent != nil {
		issuerSent = sent.Issuer
	}
	issuerValue := customizationIssuerToState(issuerSent, issuer, childTypes(attrTypes, "issuer"), diags)
	subject := b.Subject
	if subject == nil && sent != nil {
		subject = sent.Subject
	}
	var subjectSent *customizationSubjectBody
	if sent != nil {
		subjectSent = sent.Subject
	}
	subjectValue := customizationSubjectToState(subjectSent, subject, childTypes(attrTypes, "subject"), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"issuer":  issuerValue,
		"subject": subjectValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- rules_

type customizationRules_Plan struct {
	Filter      basetypes.ObjectValue `tfsdk:"filter"`
	UrlPatterns types.List            `tfsdk:"url_patterns"`
}

type customizationRules_Body struct {
	Filter      *customizationFilterBody `json:"filter,omitempty"`
	UrlPatterns []string                 `json:"urlPatterns"`
}

func customizationRules_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationRules_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationRules_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationRules_Body{}
	if !p.Filter.IsNull() && !p.Filter.IsUnknown() {
		b.Filter = customizationFilterToBody(ctx, p.Filter, diags)
	}
	if !p.UrlPatterns.IsNull() && !p.UrlPatterns.IsUnknown() {
		diags.Append(p.UrlPatterns.ElementsAs(ctx, &b.UrlPatterns, false)...)
	}
	return b
}

func customizationRules_ToState(sent, got *customizationRules_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	filter := b.Filter
	if filter == nil && sent != nil {
		filter = sent.Filter
	}
	var filterSent *customizationFilterBody
	if sent != nil {
		filterSent = sent.Filter
	}
	filterValue := customizationFilterToState(filterSent, filter, childTypes(attrTypes, "filter"), diags)
	urlPatterns := b.UrlPatterns
	if urlPatterns == nil && sent != nil {
		urlPatterns = sent.UrlPatterns
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"filter":       filterValue,
		"url_patterns": stringsToState(urlPatterns, diags),
	})
	diags.Append(d...)
	return v
}

// -------------------------------- automatic_client_certificate_selection

type customizationAutomaticClientCertificateSelectionPlan struct {
	Action types.String `tfsdk:"action"`
	Rules_ types.List   `tfsdk:"rules"`
}

type customizationAutomaticClientCertificateSelectionBody struct {
	Action string                    `json:"action"`
	Rules_ []customizationRules_Body `json:"rules,omitempty"`
}

func customizationAutomaticClientCertificateSelectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationAutomaticClientCertificateSelectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationAutomaticClientCertificateSelectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationAutomaticClientCertificateSelectionBody{Action: p.Action.ValueString()}
	if !p.Rules_.IsNull() && !p.Rules_.IsUnknown() {
		var elems []gen.Rules_Value
		diags.Append(p.Rules_.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationRules_ToBody(ctx, obj, diags); c != nil {
				b.Rules_ = append(b.Rules_, *c)
			}
		}
	}
	return b
}

func customizationAutomaticClientCertificateSelectionToState(ctx context.Context, sent, got *customizationAutomaticClientCertificateSelectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	rules := b.Rules_
	if rules == nil && sent != nil {
		rules = sent.Rules_
	}
	var rulesValueRows []map[string]attr.Value
	if rules != nil {
		var sentRules_ []customizationRules_Body
		if sent != nil {
			sentRules_ = sent.Rules_
		}
		rulesPaired := pairSent(sentRules_, rules, nil)
		rulesValueRows = make([]map[string]attr.Value, 0, len(rules))
		for i := range rules {
			ov := customizationRules_ToState(rulesPaired[i], &rules[i], elementTypes(attrTypes, "rules"), diags)
			rulesValueRows = append(rulesValueRows, ov.Attributes())
		}
	}
	rulesValue := objectList(ctx, attrTypes["rules"], rulesValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action": types.StringValue(b.Action),
		"rules":  rulesValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------------ link

type customizationLinkPlan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type customizationLinkBody struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func customizationLinkToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationLinkBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationLinkPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationLinkBody{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func customizationLinkToState(sent, got *customizationLinkBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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

// ------------------------------------------------------------- overrides

type customizationOverridesPlan struct {
	Description types.String          `tfsdk:"description"`
	Link        basetypes.ObjectValue `tfsdk:"link"`
	Title       types.String          `tfsdk:"title"`
	Trigger     types.String          `tfsdk:"trigger"`
}

type customizationOverridesBody struct {
	Description *string                `json:"description,omitempty"`
	Link        *customizationLinkBody `json:"link,omitempty"`
	Title       *string                `json:"title,omitempty"`
	Trigger     string                 `json:"trigger"`
}

func customizationOverridesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationOverridesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationOverridesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationOverridesBody{Trigger: p.Trigger.ValueString()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.Link.IsNull() && !p.Link.IsUnknown() {
		b.Link = customizationLinkToBody(ctx, p.Link, diags)
	}
	if !p.Title.IsNull() && !p.Title.IsUnknown() {
		v := p.Title.ValueString()
		b.Title = &v
	}
	return b
}

func customizationOverridesToState(sent, got *customizationOverridesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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
	link := b.Link
	if link == nil && sent != nil {
		link = sent.Link
	}
	var linkSent *customizationLinkBody
	if sent != nil {
		linkSent = sent.Link
	}
	linkValue := customizationLinkToState(linkSent, link, childTypes(attrTypes, "link"), diags)
	title := b.Title
	if title == nil && sent != nil {
		title = sent.Title
	}
	titleValue := types.StringNull()
	if title != nil {
		titleValue = types.StringValue(*title)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description": descriptionValue,
		"link":        linkValue,
		"title":       titleValue,
		"trigger":     types.StringValue(b.Trigger),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- custom_texts

type customizationCustomTextsPlan struct {
	Mode      types.String `tfsdk:"mode"`
	Overrides types.List   `tfsdk:"overrides"`
}

type customizationCustomTextsBody struct {
	Mode      string                       `json:"mode"`
	Overrides []customizationOverridesBody `json:"overrides,omitempty"`
}

func customizationCustomTextsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCustomTextsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCustomTextsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationCustomTextsBody{Mode: p.Mode.ValueString()}
	if !p.Overrides.IsNull() && !p.Overrides.IsUnknown() {
		var elems []gen.OverridesValue
		diags.Append(p.Overrides.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationOverridesToBody(ctx, obj, diags); c != nil {
				b.Overrides = append(b.Overrides, *c)
			}
		}
	}
	return b
}

func customizationCustomTextsToState(ctx context.Context, sent, got *customizationCustomTextsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	overrides := b.Overrides
	if overrides == nil && sent != nil {
		overrides = sent.Overrides
	}
	var overridesValueRows []map[string]attr.Value
	if overrides != nil {
		var sentOverrides []customizationOverridesBody
		if sent != nil {
			sentOverrides = sent.Overrides
		}
		overridesPaired := pairSent(sentOverrides, overrides, func(e *customizationOverridesBody) string { return e.Trigger })
		overridesValueRows = make([]map[string]attr.Value, 0, len(overrides))
		for i := range overrides {
			ov := customizationOverridesToState(overridesPaired[i], &overrides[i], elementTypes(attrTypes, "overrides"), diags)
			overridesValueRows = append(overridesValueRows, ov.Attributes())
		}
	}
	overridesValue := objectList(ctx, attrTypes["overrides"], overridesValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mode":      types.StringValue(b.Mode),
		"overrides": overridesValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- force_rollback

type customizationForceRollbackPlan struct {
	Mac     types.Bool `tfsdk:"mac"`
	Windows types.Bool `tfsdk:"windows"`
}

type customizationForceRollbackBody struct {
	Mac     *bool `json:"mac,omitempty"`
	Windows *bool `json:"windows,omitempty"`
}

func customizationForceRollbackToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationForceRollbackBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationForceRollbackPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationForceRollbackBody{}
	if !p.Mac.IsNull() && !p.Mac.IsUnknown() {
		v := p.Mac.ValueBool()
		b.Mac = &v
	}
	if !p.Windows.IsNull() && !p.Windows.IsUnknown() {
		v := p.Windows.ValueBool()
		b.Windows = &v
	}
	return b
}

func customizationForceRollbackToState(sent, got *customizationForceRollbackBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	mac := b.Mac
	if mac == nil && sent != nil {
		mac = sent.Mac
	}
	macValue := types.BoolNull()
	if mac != nil {
		macValue = types.BoolValue(*mac)
	}
	windows := b.Windows
	if windows == nil && sent != nil {
		windows = sent.Windows
	}
	windowsValue := types.BoolNull()
	if windows != nil {
		windowsValue = types.BoolValue(*windows)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mac":     macValue,
		"windows": windowsValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- pinned_versions

type customizationPinnedVersionsPlan struct {
	Mac     types.String `tfsdk:"mac"`
	Windows types.String `tfsdk:"windows"`
}

type customizationPinnedVersionsBody struct {
	Mac     string `json:"mac"`
	Windows string `json:"windows"`
}

func customizationPinnedVersionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationPinnedVersionsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationPinnedVersionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationPinnedVersionsBody{Mac: p.Mac.ValueString(), Windows: p.Windows.ValueString()}
	return b
}

func customizationPinnedVersionsToState(sent, got *customizationPinnedVersionsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mac":     types.StringValue(b.Mac),
		"windows": types.StringValue(b.Windows),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------- deployment_upgrade

type customizationDeploymentUpgradePlan struct {
	ExpediteCriticalSecurityUpdates types.Bool            `tfsdk:"expedite_critical_security_updates"`
	ForceRollback                   basetypes.ObjectValue `tfsdk:"force_rollback"`
	GracePeriodHours                types.Int64           `tfsdk:"grace_period_hours"`
	MajorReleaseDelayDays           types.Int64           `tfsdk:"major_release_delay_days"`
	Mode                            types.String          `tfsdk:"mode"`
	PatchDelayDays                  types.Int64           `tfsdk:"patch_delay_days"`
	PinnedVersions                  basetypes.ObjectValue `tfsdk:"pinned_versions"`
	VersionUpdateDelayDays          types.Int64           `tfsdk:"version_update_delay_days"`
}

type customizationDeploymentUpgradeBody struct {
	ExpediteCriticalSecurityUpdates *bool                            `json:"expediteCriticalSecurityUpdates,omitempty"`
	ForceRollback                   *customizationForceRollbackBody  `json:"forceRollback,omitempty"`
	GracePeriodHours                *int64                           `json:"gracePeriodHours,omitempty"`
	MajorReleaseDelayDays           *int64                           `json:"majorReleaseDelayDays,omitempty"`
	Mode                            string                           `json:"mode"`
	PatchDelayDays                  *int64                           `json:"patchDelayDays,omitempty"`
	PinnedVersions                  *customizationPinnedVersionsBody `json:"pinnedVersions,omitempty"`
	VersionUpdateDelayDays          *int64                           `json:"versionUpdateDelayDays,omitempty"`
}

func customizationDeploymentUpgradeToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationDeploymentUpgradeBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationDeploymentUpgradePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationDeploymentUpgradeBody{Mode: p.Mode.ValueString()}
	if !p.ExpediteCriticalSecurityUpdates.IsNull() && !p.ExpediteCriticalSecurityUpdates.IsUnknown() {
		v := p.ExpediteCriticalSecurityUpdates.ValueBool()
		b.ExpediteCriticalSecurityUpdates = &v
	}
	if !p.ForceRollback.IsNull() && !p.ForceRollback.IsUnknown() {
		b.ForceRollback = customizationForceRollbackToBody(ctx, p.ForceRollback, diags)
	}
	if !p.GracePeriodHours.IsNull() && !p.GracePeriodHours.IsUnknown() {
		v := p.GracePeriodHours.ValueInt64()
		b.GracePeriodHours = &v
	}
	if !p.MajorReleaseDelayDays.IsNull() && !p.MajorReleaseDelayDays.IsUnknown() {
		v := p.MajorReleaseDelayDays.ValueInt64()
		b.MajorReleaseDelayDays = &v
	}
	if !p.PatchDelayDays.IsNull() && !p.PatchDelayDays.IsUnknown() {
		v := p.PatchDelayDays.ValueInt64()
		b.PatchDelayDays = &v
	}
	if !p.PinnedVersions.IsNull() && !p.PinnedVersions.IsUnknown() {
		b.PinnedVersions = customizationPinnedVersionsToBody(ctx, p.PinnedVersions, diags)
	}
	if !p.VersionUpdateDelayDays.IsNull() && !p.VersionUpdateDelayDays.IsUnknown() {
		v := p.VersionUpdateDelayDays.ValueInt64()
		b.VersionUpdateDelayDays = &v
	}
	return b
}

func customizationDeploymentUpgradeToState(sent, got *customizationDeploymentUpgradeBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	expediteCriticalSecurityUpdates := b.ExpediteCriticalSecurityUpdates
	if expediteCriticalSecurityUpdates == nil && sent != nil {
		expediteCriticalSecurityUpdates = sent.ExpediteCriticalSecurityUpdates
	}
	expediteCriticalSecurityUpdatesValue := types.BoolNull()
	if expediteCriticalSecurityUpdates != nil {
		expediteCriticalSecurityUpdatesValue = types.BoolValue(*expediteCriticalSecurityUpdates)
	}
	forceRollback := b.ForceRollback
	if forceRollback == nil && sent != nil {
		forceRollback = sent.ForceRollback
	}
	var forceRollbackSent *customizationForceRollbackBody
	if sent != nil {
		forceRollbackSent = sent.ForceRollback
	}
	forceRollbackValue := customizationForceRollbackToState(forceRollbackSent, forceRollback, childTypes(attrTypes, "force_rollback"), diags)
	gracePeriodHours := b.GracePeriodHours
	if gracePeriodHours == nil && sent != nil {
		gracePeriodHours = sent.GracePeriodHours
	}
	gracePeriodHoursValue := types.Int64Null()
	if gracePeriodHours != nil {
		gracePeriodHoursValue = types.Int64Value(*gracePeriodHours)
	}
	majorReleaseDelayDays := b.MajorReleaseDelayDays
	if majorReleaseDelayDays == nil && sent != nil {
		majorReleaseDelayDays = sent.MajorReleaseDelayDays
	}
	majorReleaseDelayDaysValue := types.Int64Null()
	if majorReleaseDelayDays != nil {
		majorReleaseDelayDaysValue = types.Int64Value(*majorReleaseDelayDays)
	}
	patchDelayDays := b.PatchDelayDays
	if patchDelayDays == nil && sent != nil {
		patchDelayDays = sent.PatchDelayDays
	}
	patchDelayDaysValue := types.Int64Null()
	if patchDelayDays != nil {
		patchDelayDaysValue = types.Int64Value(*patchDelayDays)
	}
	pinnedVersions := b.PinnedVersions
	if pinnedVersions == nil && sent != nil {
		pinnedVersions = sent.PinnedVersions
	}
	var pinnedVersionsSent *customizationPinnedVersionsBody
	if sent != nil {
		pinnedVersionsSent = sent.PinnedVersions
	}
	pinnedVersionsValue := customizationPinnedVersionsToState(pinnedVersionsSent, pinnedVersions, childTypes(attrTypes, "pinned_versions"), diags)
	versionUpdateDelayDays := b.VersionUpdateDelayDays
	if versionUpdateDelayDays == nil && sent != nil {
		versionUpdateDelayDays = sent.VersionUpdateDelayDays
	}
	versionUpdateDelayDaysValue := types.Int64Null()
	if versionUpdateDelayDays != nil {
		versionUpdateDelayDaysValue = types.Int64Value(*versionUpdateDelayDays)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"expedite_critical_security_updates": expediteCriticalSecurityUpdatesValue,
		"force_rollback":                     forceRollbackValue,
		"grace_period_hours":                 gracePeriodHoursValue,
		"major_release_delay_days":           majorReleaseDelayDaysValue,
		"mode":                               types.StringValue(b.Mode),
		"patch_delay_days":                   patchDelayDaysValue,
		"pinned_versions":                    pinnedVersionsValue,
		"version_update_delay_days":          versionUpdateDelayDaysValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- policies

type customizationPoliciesPlan struct {
	Policy types.String `tfsdk:"policy"`
	Value  types.String `tfsdk:"value"`
}

// Value is raw JSON on the wire. The spec leaves the Chromium policy value
// untyped ("any JSON type"), and Terraform has no such type, so the schema models
// it as a string holding encoded JSON and the practitioner writes jsonencode(...).
// It must be spliced into the payload as JSON, not sent as a quoted string — the
// API type-checks each value against its policy and rejects a string where the
// policy expects, say, an array.
type customizationPoliciesBody struct {
	Policy string          `json:"policy"`
	Value  json.RawMessage `json:"value"`
}

func customizationPoliciesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationPoliciesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationPoliciesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationPoliciesBody{Policy: p.Policy.ValueString()}
	raw := p.Value.ValueString()
	if !json.Valid([]byte(raw)) {
		diags.AddError(
			"Invalid Chromium policy value",
			fmt.Sprintf("controls.enterprise_browser_policies.policies value for %q must be "+
				"JSON-encoded, e.g. jsonencode(true) or jsonencode([\"a\"]); got: %s",
				b.Policy, raw),
		)
		return b
	}
	b.Value = json.RawMessage(raw)
	return b
}

func customizationPoliciesToState(sent, got *customizationPoliciesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"policy": types.StringValue(b.Policy),
		// Compacted so the response matches what jsonencode produced, rather than
		// differing only by the server's whitespace.
		"value": types.StringValue(compactJSON(b.Value)),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------- enterprise_browser_policies

type customizationEnterpriseBrowserPoliciesPlan struct {
	Mode     types.String `tfsdk:"mode"`
	Policies types.List   `tfsdk:"policies"`
}

type customizationEnterpriseBrowserPoliciesBody struct {
	Mode     string                      `json:"mode"`
	Policies []customizationPoliciesBody `json:"policies,omitempty"`
}

func customizationEnterpriseBrowserPoliciesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationEnterpriseBrowserPoliciesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationEnterpriseBrowserPoliciesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationEnterpriseBrowserPoliciesBody{Mode: p.Mode.ValueString()}
	if !p.Policies.IsNull() && !p.Policies.IsUnknown() {
		var elems []gen.PoliciesValue
		diags.Append(p.Policies.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationPoliciesToBody(ctx, obj, diags); c != nil {
				b.Policies = append(b.Policies, *c)
			}
		}
	}
	return b
}

func customizationEnterpriseBrowserPoliciesToState(ctx context.Context, sent, got *customizationEnterpriseBrowserPoliciesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	policies := b.Policies
	if policies == nil && sent != nil {
		policies = sent.Policies
	}
	var policiesValueRows []map[string]attr.Value
	if policies != nil {
		var sentPolicies []customizationPoliciesBody
		if sent != nil {
			sentPolicies = sent.Policies
		}
		policiesPaired := pairSent(sentPolicies, policies, func(e *customizationPoliciesBody) string { return e.Policy })
		policiesValueRows = make([]map[string]attr.Value, 0, len(policies))
		for i := range policies {
			ov := customizationPoliciesToState(policiesPaired[i], &policies[i], elementTypes(attrTypes, "policies"), diags)
			policiesValueRows = append(policiesValueRows, ov.Attributes())
		}
	}
	policiesValue := objectList(ctx, attrTypes["policies"], policiesValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mode":     types.StringValue(b.Mode),
		"policies": policiesValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ extensions

type customizationExtensionsPlan struct {
	CustomConfiguration types.String `tfsdk:"custom_configuration"`
	Id                  types.String `tfsdk:"id"`
	InstallInIncognito  types.Bool   `tfsdk:"install_in_incognito"`
	Pinned              types.Bool   `tfsdk:"pinned"`
	Source              types.String `tfsdk:"source"`
	SourceUrl           types.String `tfsdk:"source_url"`
}

type customizationExtensionsBody struct {
	CustomConfiguration *string `json:"customConfiguration,omitempty"`
	Id                  string  `json:"id"`
	InstallInIncognito  *bool   `json:"installInIncognito,omitempty"`
	Pinned              *bool   `json:"pinned,omitempty"`
	Source              string  `json:"source"`
	SourceUrl           *string `json:"sourceUrl,omitempty"`
}

func customizationExtensionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationExtensionsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationExtensionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationExtensionsBody{Id: p.Id.ValueString(), Source: p.Source.ValueString()}
	if !p.CustomConfiguration.IsNull() && !p.CustomConfiguration.IsUnknown() {
		v := p.CustomConfiguration.ValueString()
		b.CustomConfiguration = &v
	}
	if !p.InstallInIncognito.IsNull() && !p.InstallInIncognito.IsUnknown() {
		v := p.InstallInIncognito.ValueBool()
		b.InstallInIncognito = &v
	}
	if !p.Pinned.IsNull() && !p.Pinned.IsUnknown() {
		v := p.Pinned.ValueBool()
		b.Pinned = &v
	}
	if !p.SourceUrl.IsNull() && !p.SourceUrl.IsUnknown() {
		v := p.SourceUrl.ValueString()
		b.SourceUrl = &v
	}
	return b
}

func customizationExtensionsToState(sent, got *customizationExtensionsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customConfiguration := b.CustomConfiguration
	if customConfiguration == nil && sent != nil {
		customConfiguration = sent.CustomConfiguration
	}
	customConfigurationValue := types.StringNull()
	if customConfiguration != nil {
		customConfigurationValue = types.StringValue(*customConfiguration)
	}
	installInIncognito := b.InstallInIncognito
	if installInIncognito == nil && sent != nil {
		installInIncognito = sent.InstallInIncognito
	}
	installInIncognitoValue := types.BoolNull()
	if installInIncognito != nil {
		installInIncognitoValue = types.BoolValue(*installInIncognito)
	}
	pinned := b.Pinned
	if pinned == nil && sent != nil {
		pinned = sent.Pinned
	}
	pinnedValue := types.BoolNull()
	if pinned != nil {
		pinnedValue = types.BoolValue(*pinned)
	}
	sourceUrl := b.SourceUrl
	if sourceUrl == nil && sent != nil {
		sourceUrl = sent.SourceUrl
	}
	sourceUrlValue := types.StringNull()
	if sourceUrl != nil {
		sourceUrlValue = types.StringValue(*sourceUrl)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"custom_configuration": customConfigurationValue,
		"id":                   types.StringValue(b.Id),
		"install_in_incognito": installInIncognitoValue,
		"pinned":               pinnedValue,
		"source":               types.StringValue(b.Source),
		"source_url":           sourceUrlValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------- extension_force_install

type customizationExtensionForceInstallPlan struct {
	Extensions types.List `tfsdk:"extensions"`
}

type customizationExtensionForceInstallBody struct {
	Extensions []customizationExtensionsBody `json:"extensions"`
}

func customizationExtensionForceInstallToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationExtensionForceInstallBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationExtensionForceInstallPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationExtensionForceInstallBody{}
	if !p.Extensions.IsNull() && !p.Extensions.IsUnknown() {
		var elems []gen.ExtensionsValue
		diags.Append(p.Extensions.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationExtensionsToBody(ctx, obj, diags); c != nil {
				b.Extensions = append(b.Extensions, *c)
			}
		}
	}
	return b
}

func customizationExtensionForceInstallToState(ctx context.Context, sent, got *customizationExtensionForceInstallBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	extensions := b.Extensions
	if extensions == nil && sent != nil {
		extensions = sent.Extensions
	}
	var extensionsValueRows []map[string]attr.Value
	if extensions != nil {
		var sentExtensions []customizationExtensionsBody
		if sent != nil {
			sentExtensions = sent.Extensions
		}
		extensionsPaired := pairSent(sentExtensions, extensions, func(e *customizationExtensionsBody) string { return e.Id })
		extensionsValueRows = make([]map[string]attr.Value, 0, len(extensions))
		for i := range extensions {
			ov := customizationExtensionsToState(extensionsPaired[i], &extensions[i], elementTypes(attrTypes, "extensions"), diags)
			extensionsValueRows = append(extensionsValueRows, ov.Attributes())
		}
	}
	extensionsValue := objectList(ctx, attrTypes["extensions"], extensionsValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"extensions": extensionsValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- host_detection

type customizationHostDetectionPlan struct {
	ExpectedIpAddresses types.List   `tfsdk:"expected_ip_addresses"`
	Fqdn                types.String `tfsdk:"fqdn"`
}

type customizationHostDetectionBody struct {
	ExpectedIpAddresses []string `json:"expectedIpAddresses"`
	Fqdn                string   `json:"fqdn"`
}

func customizationHostDetectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationHostDetectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationHostDetectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationHostDetectionBody{Fqdn: p.Fqdn.ValueString()}
	if !p.ExpectedIpAddresses.IsNull() && !p.ExpectedIpAddresses.IsUnknown() {
		diags.Append(p.ExpectedIpAddresses.ElementsAs(ctx, &b.ExpectedIpAddresses, false)...)
	}
	return b
}

func customizationHostDetectionToState(sent, got *customizationHostDetectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	expectedIpAddresses := b.ExpectedIpAddresses
	if expectedIpAddresses == nil && sent != nil {
		expectedIpAddresses = sent.ExpectedIpAddresses
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"expected_ip_addresses": stringsToState(expectedIpAddresses, diags),
		"fqdn":                  types.StringValue(b.Fqdn),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------- internal_network_detection

type customizationInternalNetworkDetectionPlan struct {
	Action         types.String          `tfsdk:"action"`
	AgentDetection types.Bool            `tfsdk:"agent_detection"`
	HostDetection  basetypes.ObjectValue `tfsdk:"host_detection"`
}

type customizationInternalNetworkDetectionBody struct {
	Action         string                          `json:"action"`
	AgentDetection *bool                           `json:"agentDetection,omitempty"`
	HostDetection  *customizationHostDetectionBody `json:"hostDetection,omitempty"`
}

func customizationInternalNetworkDetectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationInternalNetworkDetectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationInternalNetworkDetectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationInternalNetworkDetectionBody{Action: p.Action.ValueString()}
	if !p.AgentDetection.IsNull() && !p.AgentDetection.IsUnknown() {
		v := p.AgentDetection.ValueBool()
		b.AgentDetection = &v
	}
	if !p.HostDetection.IsNull() && !p.HostDetection.IsUnknown() {
		b.HostDetection = customizationHostDetectionToBody(ctx, p.HostDetection, diags)
	}
	return b
}

func customizationInternalNetworkDetectionToState(sent, got *customizationInternalNetworkDetectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	agentDetection := b.AgentDetection
	if agentDetection == nil && sent != nil {
		agentDetection = sent.AgentDetection
	}
	agentDetectionValue := types.BoolNull()
	if agentDetection != nil {
		agentDetectionValue = types.BoolValue(*agentDetection)
	}
	hostDetection := b.HostDetection
	if hostDetection == nil && sent != nil {
		hostDetection = sent.HostDetection
	}
	var hostDetectionSent *customizationHostDetectionBody
	if sent != nil {
		hostDetectionSent = sent.HostDetection
	}
	hostDetectionValue := customizationHostDetectionToState(hostDetectionSent, hostDetection, childTypes(attrTypes, "host_detection"), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":          types.StringValue(b.Action),
		"agent_detection": agentDetectionValue,
		"host_detection":  hostDetectionValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------ pinned_shortcuts

type customizationPinnedShortcutsPlan struct {
	Name           types.String `tfsdk:"name"`
	ShortcutIconId types.String `tfsdk:"shortcut_icon_id"`
	Url            types.String `tfsdk:"url"`
}

type customizationPinnedShortcutsBody struct {
	Name           string  `json:"name"`
	ShortcutIconId *string `json:"shortcutIconId,omitempty"`
	Url            string  `json:"url"`
}

func customizationPinnedShortcutsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationPinnedShortcutsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationPinnedShortcutsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationPinnedShortcutsBody{Name: p.Name.ValueString(), Url: p.Url.ValueString()}
	if !p.ShortcutIconId.IsNull() && !p.ShortcutIconId.IsUnknown() {
		v := p.ShortcutIconId.ValueString()
		b.ShortcutIconId = &v
	}
	return b
}

func customizationPinnedShortcutsToState(sent, got *customizationPinnedShortcutsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	shortcutIconId := b.ShortcutIconId
	if shortcutIconId == nil && sent != nil {
		shortcutIconId = sent.ShortcutIconId
	}
	shortcutIconIdValue := types.StringNull()
	if shortcutIconId != nil {
		shortcutIconIdValue = types.StringValue(*shortcutIconId)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"name":             types.StringValue(b.Name),
		"shortcut_icon_id": shortcutIconIdValue,
		"url":              types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------------ apps

type customizationAppsPlan struct {
	Name           types.String `tfsdk:"name"`
	ShortcutIconId types.String `tfsdk:"shortcut_icon_id"`
	Url            types.String `tfsdk:"url"`
}

type customizationAppsBody struct {
	Name           string  `json:"name"`
	ShortcutIconId *string `json:"shortcutIconId,omitempty"`
	Url            string  `json:"url"`
}

func customizationAppsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationAppsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationAppsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationAppsBody{Name: p.Name.ValueString(), Url: p.Url.ValueString()}
	if !p.ShortcutIconId.IsNull() && !p.ShortcutIconId.IsUnknown() {
		v := p.ShortcutIconId.ValueString()
		b.ShortcutIconId = &v
	}
	return b
}

func customizationAppsToState(sent, got *customizationAppsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	shortcutIconId := b.ShortcutIconId
	if shortcutIconId == nil && sent != nil {
		shortcutIconId = sent.ShortcutIconId
	}
	shortcutIconIdValue := types.StringNull()
	if shortcutIconId != nil {
		shortcutIconIdValue = types.StringValue(*shortcutIconId)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"name":             types.StringValue(b.Name),
		"shortcut_icon_id": shortcutIconIdValue,
		"url":              types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- sections

type customizationSectionsPlan struct {
	ApplicationGroupIds types.List   `tfsdk:"application_group_ids"`
	Apps                types.List   `tfsdk:"apps"`
	Id                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	Position            types.Int64  `tfsdk:"position"`
	Type_               types.String `tfsdk:"type_"`
	Visible             types.Bool   `tfsdk:"visible"`
}

type customizationSectionsBody struct {
	ApplicationGroupIds []string                `json:"applicationGroupIds,omitempty"`
	Apps                []customizationAppsBody `json:"apps,omitempty"`
	Id                  string                  `json:"id"`
	Name                string                  `json:"name"`
	Position            int64                   `json:"position"`
	Type_               string                  `json:"type"`
	Visible             bool                    `json:"visible"`
}

func customizationSectionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationSectionsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationSectionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationSectionsBody{Id: p.Id.ValueString(), Name: p.Name.ValueString(), Position: p.Position.ValueInt64(), Type_: p.Type_.ValueString(), Visible: p.Visible.ValueBool()}
	if !p.ApplicationGroupIds.IsNull() && !p.ApplicationGroupIds.IsUnknown() {
		diags.Append(p.ApplicationGroupIds.ElementsAs(ctx, &b.ApplicationGroupIds, false)...)
	}
	if !p.Apps.IsNull() && !p.Apps.IsUnknown() {
		var elems []gen.AppsValue
		diags.Append(p.Apps.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationAppsToBody(ctx, obj, diags); c != nil {
				b.Apps = append(b.Apps, *c)
			}
		}
	}
	return b
}

func customizationSectionsToState(ctx context.Context, sent, got *customizationSectionsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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
	apps := b.Apps
	if apps == nil && sent != nil {
		apps = sent.Apps
	}
	var appsValueRows []map[string]attr.Value
	if apps != nil {
		var sentApps []customizationAppsBody
		if sent != nil {
			sentApps = sent.Apps
		}
		appsPaired := pairSent(sentApps, apps, func(e *customizationAppsBody) string { return e.Url })
		appsValueRows = make([]map[string]attr.Value, 0, len(apps))
		for i := range apps {
			ov := customizationAppsToState(appsPaired[i], &apps[i], elementTypes(attrTypes, "apps"), diags)
			appsValueRows = append(appsValueRows, ov.Attributes())
		}
	}
	appsValue := objectList(ctx, attrTypes["apps"], appsValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"application_group_ids": stringsToState(applicationGroupIds, diags),
		"apps":                  appsValue,
		"id":                    types.StringValue(b.Id),
		"name":                  types.StringValue(b.Name),
		"position":              types.Int64Value(b.Position),
		"type_":                 types.StringValue(b.Type_),
		"visible":               types.BoolValue(b.Visible),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------- shortcuts

type customizationShortcutsPlan struct {
	Name           types.String `tfsdk:"name"`
	Pinned         types.Bool   `tfsdk:"pinned"`
	ShortcutIconId types.String `tfsdk:"shortcut_icon_id"`
	Url            types.String `tfsdk:"url"`
}

type customizationShortcutsBody struct {
	Name           string  `json:"name"`
	Pinned         *bool   `json:"pinned,omitempty"`
	ShortcutIconId *string `json:"shortcutIconId,omitempty"`
	Url            string  `json:"url"`
}

func customizationShortcutsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationShortcutsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationShortcutsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationShortcutsBody{Name: p.Name.ValueString(), Url: p.Url.ValueString()}
	if !p.Pinned.IsNull() && !p.Pinned.IsUnknown() {
		v := p.Pinned.ValueBool()
		b.Pinned = &v
	}
	if !p.ShortcutIconId.IsNull() && !p.ShortcutIconId.IsUnknown() {
		v := p.ShortcutIconId.ValueString()
		b.ShortcutIconId = &v
	}
	return b
}

func customizationShortcutsToState(sent, got *customizationShortcutsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	pinned := b.Pinned
	if pinned == nil && sent != nil {
		pinned = sent.Pinned
	}
	pinnedValue := types.BoolNull()
	if pinned != nil {
		pinnedValue = types.BoolValue(*pinned)
	}
	shortcutIconId := b.ShortcutIconId
	if shortcutIconId == nil && sent != nil {
		shortcutIconId = sent.ShortcutIconId
	}
	shortcutIconIdValue := types.StringNull()
	if shortcutIconId != nil {
		shortcutIconIdValue = types.StringValue(*shortcutIconId)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"name":             types.StringValue(b.Name),
		"pinned":           pinnedValue,
		"shortcut_icon_id": shortcutIconIdValue,
		"url":              types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- managed_shortcuts

type customizationManagedShortcutsPlan struct {
	Mode            types.String `tfsdk:"mode"`
	PinnedShortcuts types.List   `tfsdk:"pinned_shortcuts"`
	Sections        types.List   `tfsdk:"sections"`
	Shortcuts       types.List   `tfsdk:"shortcuts"`
}

type customizationManagedShortcutsBody struct {
	Mode            string                             `json:"mode"`
	PinnedShortcuts []customizationPinnedShortcutsBody `json:"pinnedShortcuts,omitempty"`
	Sections        []customizationSectionsBody        `json:"sections,omitempty"`
	Shortcuts       []customizationShortcutsBody       `json:"shortcuts,omitempty"`
}

func customizationManagedShortcutsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationManagedShortcutsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationManagedShortcutsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationManagedShortcutsBody{Mode: p.Mode.ValueString()}
	if !p.PinnedShortcuts.IsNull() && !p.PinnedShortcuts.IsUnknown() {
		var elems []gen.PinnedShortcutsValue
		diags.Append(p.PinnedShortcuts.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationPinnedShortcutsToBody(ctx, obj, diags); c != nil {
				b.PinnedShortcuts = append(b.PinnedShortcuts, *c)
			}
		}
	}
	if !p.Sections.IsNull() && !p.Sections.IsUnknown() {
		var elems []gen.SectionsValue
		diags.Append(p.Sections.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationSectionsToBody(ctx, obj, diags); c != nil {
				b.Sections = append(b.Sections, *c)
			}
		}
	}
	if !p.Shortcuts.IsNull() && !p.Shortcuts.IsUnknown() {
		var elems []gen.ShortcutsValue
		diags.Append(p.Shortcuts.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationShortcutsToBody(ctx, obj, diags); c != nil {
				b.Shortcuts = append(b.Shortcuts, *c)
			}
		}
	}
	return b
}

func customizationManagedShortcutsToState(ctx context.Context, sent, got *customizationManagedShortcutsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	pinnedShortcuts := b.PinnedShortcuts
	if pinnedShortcuts == nil && sent != nil {
		pinnedShortcuts = sent.PinnedShortcuts
	}
	var pinnedShortcutsValueRows []map[string]attr.Value
	if pinnedShortcuts != nil {
		var sentPinnedShortcuts []customizationPinnedShortcutsBody
		if sent != nil {
			sentPinnedShortcuts = sent.PinnedShortcuts
		}
		pinnedShortcutsPaired := pairSent(sentPinnedShortcuts, pinnedShortcuts, func(e *customizationPinnedShortcutsBody) string { return e.Url })
		pinnedShortcutsValueRows = make([]map[string]attr.Value, 0, len(pinnedShortcuts))
		for i := range pinnedShortcuts {
			ov := customizationPinnedShortcutsToState(pinnedShortcutsPaired[i], &pinnedShortcuts[i], elementTypes(attrTypes, "pinned_shortcuts"), diags)
			pinnedShortcutsValueRows = append(pinnedShortcutsValueRows, ov.Attributes())
		}
	}
	pinnedShortcutsValue := objectList(ctx, attrTypes["pinned_shortcuts"], pinnedShortcutsValueRows, diags)
	sections := b.Sections
	if sections == nil && sent != nil {
		sections = sent.Sections
	}
	var sectionsValueRows []map[string]attr.Value
	if sections != nil {
		var sentSections []customizationSectionsBody
		if sent != nil {
			sentSections = sent.Sections
		}
		sectionsPaired := pairSent(sentSections, sections, func(e *customizationSectionsBody) string { return e.Id })
		sectionsValueRows = make([]map[string]attr.Value, 0, len(sections))
		for i := range sections {
			ov := customizationSectionsToState(ctx, sectionsPaired[i], &sections[i], elementTypes(attrTypes, "sections"), diags)
			sectionsValueRows = append(sectionsValueRows, ov.Attributes())
		}
	}
	sectionsValue := objectList(ctx, attrTypes["sections"], sectionsValueRows, diags)
	shortcuts := b.Shortcuts
	if shortcuts == nil && sent != nil {
		shortcuts = sent.Shortcuts
	}
	var shortcutsValueRows []map[string]attr.Value
	if shortcuts != nil {
		var sentShortcuts []customizationShortcutsBody
		if sent != nil {
			sentShortcuts = sent.Shortcuts
		}
		shortcutsPaired := pairSent(sentShortcuts, shortcuts, func(e *customizationShortcutsBody) string { return e.Url })
		shortcutsValueRows = make([]map[string]attr.Value, 0, len(shortcuts))
		for i := range shortcuts {
			ov := customizationShortcutsToState(shortcutsPaired[i], &shortcuts[i], elementTypes(attrTypes, "shortcuts"), diags)
			shortcutsValueRows = append(shortcutsValueRows, ov.Attributes())
		}
	}
	shortcutsValue := objectList(ctx, attrTypes["shortcuts"], shortcutsValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"mode":             types.StringValue(b.Mode),
		"pinned_shortcuts": pinnedShortcutsValue,
		"sections":         sectionsValue,
		"shortcuts":        shortcutsValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------- customize

type customizationCustomizePlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationCustomizeBody struct {
	Enabled bool `json:"enabled"`
}

func customizationCustomizeToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCustomizeBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCustomizePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationCustomizeBody{Enabled: p.Enabled.ValueBool()}
	return b
}

func customizationCustomizeToState(sent, got *customizationCustomizeBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------- extension

type customizationExtensionPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationExtensionBody struct {
	Enabled bool `json:"enabled"`
}

func customizationExtensionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationExtensionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationExtensionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationExtensionBody{Enabled: p.Enabled.ValueBool()}
	return b
}

func customizationExtensionToState(sent, got *customizationExtensionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------------- import_

type customizationImport_Plan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationImport_Body struct {
	Enabled bool `json:"enabled"`
}

func customizationImport_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationImport_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationImport_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationImport_Body{Enabled: p.Enabled.ValueBool()}
	return b
}

func customizationImport_ToState(sent, got *customizationImport_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- mobile

type customizationMobilePlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationMobileBody struct {
	Enabled bool `json:"enabled"`
}

func customizationMobileToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationMobileBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationMobilePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationMobileBody{Enabled: p.Enabled.ValueBool()}
	return b
}

func customizationMobileToState(sent, got *customizationMobileBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------ password_manager

type customizationPasswordManagerPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationPasswordManagerBody struct {
	Enabled bool `json:"enabled"`
}

func customizationPasswordManagerToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationPasswordManagerBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationPasswordManagerPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationPasswordManagerBody{Enabled: p.Enabled.ValueBool()}
	return b
}

func customizationPasswordManagerToState(sent, got *customizationPasswordManagerBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- policy

type customizationPolicyPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationPolicyBody struct {
	Enabled bool `json:"enabled"`
}

func customizationPolicyToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationPolicyBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationPolicyPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationPolicyBody{Enabled: p.Enabled.ValueBool()}
	return b
}

func customizationPolicyToState(sent, got *customizationPolicyBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------- restriction

type customizationRestrictionPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationRestrictionBody struct {
	Enabled bool `json:"enabled"`
}

func customizationRestrictionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationRestrictionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationRestrictionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationRestrictionBody{Enabled: p.Enabled.ValueBool()}
	return b
}

func customizationRestrictionToState(sent, got *customizationRestrictionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- link_

type customizationLink_Plan struct {
	Label types.String `tfsdk:"label"`
	Url   types.String `tfsdk:"url"`
}

type customizationLink_Body struct {
	Label string `json:"label"`
	Url   string `json:"url"`
}

func customizationLink_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationLink_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationLink_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationLink_Body{Label: p.Label.ValueString(), Url: p.Url.ValueString()}
	return b
}

func customizationLink_ToState(sent, got *customizationLink_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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

// --------------------------------------------------------------- welcome

type customizationWelcomePlan struct {
	Description types.String          `tfsdk:"description"`
	Enabled     types.Bool            `tfsdk:"enabled"`
	Link_       basetypes.ObjectValue `tfsdk:"link"`
	Title       types.String          `tfsdk:"title"`
}

type customizationWelcomeBody struct {
	Description *string                 `json:"description,omitempty"`
	Enabled     bool                    `json:"enabled"`
	Link_       *customizationLink_Body `json:"link,omitempty"`
	Title       *string                 `json:"title,omitempty"`
}

func customizationWelcomeToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationWelcomeBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationWelcomePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationWelcomeBody{Enabled: p.Enabled.ValueBool()}
	if !p.Description.IsNull() && !p.Description.IsUnknown() {
		v := p.Description.ValueString()
		b.Description = &v
	}
	if !p.Link_.IsNull() && !p.Link_.IsUnknown() {
		b.Link_ = customizationLink_ToBody(ctx, p.Link_, diags)
	}
	if !p.Title.IsNull() && !p.Title.IsUnknown() {
		v := p.Title.ValueString()
		b.Title = &v
	}
	return b
}

func customizationWelcomeToState(sent, got *customizationWelcomeBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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
	link := b.Link_
	if link == nil && sent != nil {
		link = sent.Link_
	}
	var linkSent *customizationLink_Body
	if sent != nil {
		linkSent = sent.Link_
	}
	linkValue := customizationLink_ToState(linkSent, link, childTypes(attrTypes, "link"), diags)
	title := b.Title
	if title == nil && sent != nil {
		title = sent.Title
	}
	titleValue := types.StringNull()
	if title != nil {
		titleValue = types.StringValue(*title)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"description": descriptionValue,
		"enabled":     types.BoolValue(b.Enabled),
		"link":        linkValue,
		"title":       titleValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- steps

type customizationStepsPlan struct {
	Customize       basetypes.ObjectValue `tfsdk:"customize"`
	Extension       basetypes.ObjectValue `tfsdk:"extension"`
	Import_         basetypes.ObjectValue `tfsdk:"import_"`
	Mobile          basetypes.ObjectValue `tfsdk:"mobile"`
	PasswordManager basetypes.ObjectValue `tfsdk:"password_manager"`
	Policy          basetypes.ObjectValue `tfsdk:"policy"`
	Restriction     basetypes.ObjectValue `tfsdk:"restriction"`
	Welcome         basetypes.ObjectValue `tfsdk:"welcome"`
}

type customizationStepsBody struct {
	Customize       *customizationCustomizeBody       `json:"customize,omitempty"`
	Extension       *customizationExtensionBody       `json:"extension,omitempty"`
	Import_         *customizationImport_Body         `json:"import,omitempty"`
	Mobile          *customizationMobileBody          `json:"mobile,omitempty"`
	PasswordManager *customizationPasswordManagerBody `json:"passwordManager,omitempty"`
	Policy          *customizationPolicyBody          `json:"policy,omitempty"`
	Restriction     *customizationRestrictionBody     `json:"restriction,omitempty"`
	Welcome         *customizationWelcomeBody         `json:"welcome,omitempty"`
}

func customizationStepsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationStepsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationStepsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationStepsBody{}
	if !p.Customize.IsNull() && !p.Customize.IsUnknown() {
		b.Customize = customizationCustomizeToBody(ctx, p.Customize, diags)
	}
	if !p.Extension.IsNull() && !p.Extension.IsUnknown() {
		b.Extension = customizationExtensionToBody(ctx, p.Extension, diags)
	}
	if !p.Import_.IsNull() && !p.Import_.IsUnknown() {
		b.Import_ = customizationImport_ToBody(ctx, p.Import_, diags)
	}
	if !p.Mobile.IsNull() && !p.Mobile.IsUnknown() {
		b.Mobile = customizationMobileToBody(ctx, p.Mobile, diags)
	}
	if !p.PasswordManager.IsNull() && !p.PasswordManager.IsUnknown() {
		b.PasswordManager = customizationPasswordManagerToBody(ctx, p.PasswordManager, diags)
	}
	if !p.Policy.IsNull() && !p.Policy.IsUnknown() {
		b.Policy = customizationPolicyToBody(ctx, p.Policy, diags)
	}
	if !p.Restriction.IsNull() && !p.Restriction.IsUnknown() {
		b.Restriction = customizationRestrictionToBody(ctx, p.Restriction, diags)
	}
	if !p.Welcome.IsNull() && !p.Welcome.IsUnknown() {
		b.Welcome = customizationWelcomeToBody(ctx, p.Welcome, diags)
	}
	return b
}

func customizationStepsToState(sent, got *customizationStepsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	customize := b.Customize
	if customize == nil && sent != nil {
		customize = sent.Customize
	}
	var customizeSent *customizationCustomizeBody
	if sent != nil {
		customizeSent = sent.Customize
	}
	customizeValue := customizationCustomizeToState(customizeSent, customize, childTypes(attrTypes, "customize"), diags)
	extension := b.Extension
	if extension == nil && sent != nil {
		extension = sent.Extension
	}
	var extensionSent *customizationExtensionBody
	if sent != nil {
		extensionSent = sent.Extension
	}
	extensionValue := customizationExtensionToState(extensionSent, extension, childTypes(attrTypes, "extension"), diags)
	importStep := b.Import_
	if importStep == nil && sent != nil {
		importStep = sent.Import_
	}
	var importSent *customizationImport_Body
	if sent != nil {
		importSent = sent.Import_
	}
	importValue := customizationImport_ToState(importSent, importStep, childTypes(attrTypes, "import_"), diags)
	mobile := b.Mobile
	if mobile == nil && sent != nil {
		mobile = sent.Mobile
	}
	var mobileSent *customizationMobileBody
	if sent != nil {
		mobileSent = sent.Mobile
	}
	mobileValue := customizationMobileToState(mobileSent, mobile, childTypes(attrTypes, "mobile"), diags)
	passwordManager := b.PasswordManager
	if passwordManager == nil && sent != nil {
		passwordManager = sent.PasswordManager
	}
	var passwordManagerSent *customizationPasswordManagerBody
	if sent != nil {
		passwordManagerSent = sent.PasswordManager
	}
	passwordManagerValue := customizationPasswordManagerToState(passwordManagerSent, passwordManager, childTypes(attrTypes, "password_manager"), diags)
	policy := b.Policy
	if policy == nil && sent != nil {
		policy = sent.Policy
	}
	var policySent *customizationPolicyBody
	if sent != nil {
		policySent = sent.Policy
	}
	policyValue := customizationPolicyToState(policySent, policy, childTypes(attrTypes, "policy"), diags)
	restriction := b.Restriction
	if restriction == nil && sent != nil {
		restriction = sent.Restriction
	}
	var restrictionSent *customizationRestrictionBody
	if sent != nil {
		restrictionSent = sent.Restriction
	}
	restrictionValue := customizationRestrictionToState(restrictionSent, restriction, childTypes(attrTypes, "restriction"), diags)
	welcome := b.Welcome
	if welcome == nil && sent != nil {
		welcome = sent.Welcome
	}
	var welcomeSent *customizationWelcomeBody
	if sent != nil {
		welcomeSent = sent.Welcome
	}
	welcomeValue := customizationWelcomeToState(welcomeSent, welcome, childTypes(attrTypes, "welcome"), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"customize":        customizeValue,
		"extension":        extensionValue,
		"import_":          importValue,
		"mobile":           mobileValue,
		"password_manager": passwordManagerValue,
		"policy":           policyValue,
		"restriction":      restrictionValue,
		"welcome":          welcomeValue,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- onboarding_wizard

type customizationOnboardingWizardPlan struct {
	Enabled types.Bool            `tfsdk:"enabled"`
	Steps   basetypes.ObjectValue `tfsdk:"steps"`
}

type customizationOnboardingWizardBody struct {
	Enabled bool                    `json:"enabled"`
	Steps   *customizationStepsBody `json:"steps,omitempty"`
}

func customizationOnboardingWizardToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationOnboardingWizardBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationOnboardingWizardPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationOnboardingWizardBody{Enabled: p.Enabled.ValueBool()}
	if !p.Steps.IsNull() && !p.Steps.IsUnknown() {
		b.Steps = customizationStepsToBody(ctx, p.Steps, diags)
	}
	return b
}

func customizationOnboardingWizardToState(sent, got *customizationOnboardingWizardBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	steps := b.Steps
	if steps == nil && sent != nil {
		steps = sent.Steps
	}
	var stepsSent *customizationStepsBody
	if sent != nil {
		stepsSent = sent.Steps
	}
	stepsValue := customizationStepsToState(stepsSent, steps, childTypes(attrTypes, "steps"), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"steps":   stepsValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------- processes

type customizationProcessesPlan struct {
	Name types.String `tfsdk:"name"`
}

type customizationProcessesBody struct {
	Name string `json:"name"`
}

func customizationProcessesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationProcessesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationProcessesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationProcessesBody{Name: p.Name.ValueString()}
	return b
}

func customizationProcessesToState(sent, got *customizationProcessesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"name": types.StringValue(b.Name),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- suppressed_processes

type customizationSuppressedProcessesPlan struct {
	Name types.String `tfsdk:"name"`
}

type customizationSuppressedProcessesBody struct {
	Name string `json:"name"`
}

func customizationSuppressedProcessesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationSuppressedProcessesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationSuppressedProcessesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationSuppressedProcessesBody{Name: p.Name.ValueString()}
	return b
}

func customizationSuppressedProcessesToState(sent, got *customizationSuppressedProcessesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"name": types.StringValue(b.Name),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ exclusions

type customizationExclusionsPlan struct {
	Paths               types.List `tfsdk:"paths"`
	Processes           types.List `tfsdk:"processes"`
	SuppressedProcesses types.List `tfsdk:"suppressed_processes"`
}

type customizationExclusionsBody struct {
	Paths               []string                               `json:"paths,omitempty"`
	Processes           []customizationProcessesBody           `json:"processes,omitempty"`
	SuppressedProcesses []customizationSuppressedProcessesBody `json:"suppressedProcesses,omitempty"`
}

func customizationExclusionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationExclusionsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationExclusionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationExclusionsBody{}
	if !p.Paths.IsNull() && !p.Paths.IsUnknown() {
		diags.Append(p.Paths.ElementsAs(ctx, &b.Paths, false)...)
	}
	if !p.Processes.IsNull() && !p.Processes.IsUnknown() {
		var elems []gen.ProcessesValue
		diags.Append(p.Processes.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationProcessesToBody(ctx, obj, diags); c != nil {
				b.Processes = append(b.Processes, *c)
			}
		}
	}
	if !p.SuppressedProcesses.IsNull() && !p.SuppressedProcesses.IsUnknown() {
		var elems []gen.SuppressedProcessesValue
		diags.Append(p.SuppressedProcesses.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationSuppressedProcessesToBody(ctx, obj, diags); c != nil {
				b.SuppressedProcesses = append(b.SuppressedProcesses, *c)
			}
		}
	}
	return b
}

func customizationExclusionsToState(ctx context.Context, sent, got *customizationExclusionsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	paths := b.Paths
	if paths == nil && sent != nil {
		paths = sent.Paths
	}
	processes := b.Processes
	if processes == nil && sent != nil {
		processes = sent.Processes
	}
	var processesValueRows []map[string]attr.Value
	if processes != nil {
		var sentProcesses []customizationProcessesBody
		if sent != nil {
			sentProcesses = sent.Processes
		}
		processesPaired := pairSent(sentProcesses, processes, func(e *customizationProcessesBody) string { return e.Name })
		processesValueRows = make([]map[string]attr.Value, 0, len(processes))
		for i := range processes {
			ov := customizationProcessesToState(processesPaired[i], &processes[i], elementTypes(attrTypes, "processes"), diags)
			processesValueRows = append(processesValueRows, ov.Attributes())
		}
	}
	processesValue := objectList(ctx, attrTypes["processes"], processesValueRows, diags)
	suppressedProcesses := b.SuppressedProcesses
	if suppressedProcesses == nil && sent != nil {
		suppressedProcesses = sent.SuppressedProcesses
	}
	var suppressedProcessesValueRows []map[string]attr.Value
	if suppressedProcesses != nil {
		var sentSuppressedProcesses []customizationSuppressedProcessesBody
		if sent != nil {
			sentSuppressedProcesses = sent.SuppressedProcesses
		}
		suppressedProcessesPaired := pairSent(sentSuppressedProcesses, suppressedProcesses, func(e *customizationSuppressedProcessesBody) string { return e.Name })
		suppressedProcessesValueRows = make([]map[string]attr.Value, 0, len(suppressedProcesses))
		for i := range suppressedProcesses {
			ov := customizationSuppressedProcessesToState(suppressedProcessesPaired[i], &suppressedProcesses[i], elementTypes(attrTypes, "suppressed_processes"), diags)
			suppressedProcessesValueRows = append(suppressedProcessesValueRows, ov.Attributes())
		}
	}
	suppressedProcessesValue := objectList(ctx, attrTypes["suppressed_processes"], suppressedProcessesValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"paths":                stringsToState(paths, diags),
		"processes":            processesValue,
		"suppressed_processes": suppressedProcessesValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------- prisma_browser_desktop_extender

type customizationPrismaBrowserDesktopExtenderPlan struct {
	Action     types.String          `tfsdk:"action"`
	Exclusions basetypes.ObjectValue `tfsdk:"exclusions"`
}

type customizationPrismaBrowserDesktopExtenderBody struct {
	Action     string                       `json:"action"`
	Exclusions *customizationExclusionsBody `json:"exclusions,omitempty"`
}

func customizationPrismaBrowserDesktopExtenderToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationPrismaBrowserDesktopExtenderBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationPrismaBrowserDesktopExtenderPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationPrismaBrowserDesktopExtenderBody{Action: p.Action.ValueString()}
	if !p.Exclusions.IsNull() && !p.Exclusions.IsUnknown() {
		b.Exclusions = customizationExclusionsToBody(ctx, p.Exclusions, diags)
	}
	return b
}

func customizationPrismaBrowserDesktopExtenderToState(ctx context.Context, sent, got *customizationPrismaBrowserDesktopExtenderBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	exclusions := b.Exclusions
	if exclusions == nil && sent != nil {
		exclusions = sent.Exclusions
	}
	var exclusionsSent *customizationExclusionsBody
	if sent != nil {
		exclusionsSent = sent.Exclusions
	}
	exclusionsValue := customizationExclusionsToState(ctx, exclusionsSent, exclusions, childTypes(attrTypes, "exclusions"), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":     types.StringValue(b.Action),
		"exclusions": exclusionsValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------------- rules__

type customizationRules__Plan struct {
	Domain types.String `tfsdk:"domain"`
	Mode   types.String `tfsdk:"mode"`
}

type customizationRules__Body struct {
	Domain string `json:"domain"`
	Mode   string `json:"mode"`
}

func customizationRules__ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationRules__Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationRules__Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationRules__Body{Domain: p.Domain.ValueString(), Mode: p.Mode.ValueString()}
	return b
}

func customizationRules__ToState(sent, got *customizationRules__Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"domain": types.StringValue(b.Domain),
		"mode":   types.StringValue(b.Mode),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------- request_desktop_mobile_site

type customizationRequestDesktopMobileSitePlan struct {
	Rules__ types.List `tfsdk:"rules"`
}

type customizationRequestDesktopMobileSiteBody struct {
	Rules__ []customizationRules__Body `json:"rules"`
}

func customizationRequestDesktopMobileSiteToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationRequestDesktopMobileSiteBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationRequestDesktopMobileSitePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationRequestDesktopMobileSiteBody{}
	if !p.Rules__.IsNull() && !p.Rules__.IsUnknown() {
		var elems []gen.Rules__Value
		diags.Append(p.Rules__.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationRules__ToBody(ctx, obj, diags); c != nil {
				b.Rules__ = append(b.Rules__, *c)
			}
		}
	}
	return b
}

func customizationRequestDesktopMobileSiteToState(ctx context.Context, sent, got *customizationRequestDesktopMobileSiteBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	rules := b.Rules__
	if rules == nil && sent != nil {
		rules = sent.Rules__
	}
	var rulesValueRows []map[string]attr.Value
	if rules != nil {
		var sentRules__ []customizationRules__Body
		if sent != nil {
			sentRules__ = sent.Rules__
		}
		rulesPaired := pairSent(sentRules__, rules, func(e *customizationRules__Body) string { return e.Domain })
		rulesValueRows = make([]map[string]attr.Value, 0, len(rules))
		for i := range rules {
			ov := customizationRules__ToState(rulesPaired[i], &rules[i], elementTypes(attrTypes, "rules"), diags)
			rulesValueRows = append(rulesValueRows, ov.Attributes())
		}
	}
	rulesValue := objectList(ctx, attrTypes["rules"], rulesValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"rules": rulesValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------------- engines

type customizationEnginesPlan struct {
	Name types.String `tfsdk:"name"`
}

type customizationEnginesBody struct {
	Name string `json:"name"`
}

func customizationEnginesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationEnginesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationEnginesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationEnginesBody{Name: p.Name.ValueString()}
	return b
}

func customizationEnginesToState(sent, got *customizationEnginesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"name": types.StringValue(b.Name),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------- search_engine_content_filtering

type customizationSearchEngineContentFilteringPlan struct {
	Action  types.String `tfsdk:"action"`
	Engines types.List   `tfsdk:"engines"`
}

type customizationSearchEngineContentFilteringBody struct {
	Action  string                     `json:"action"`
	Engines []customizationEnginesBody `json:"engines,omitempty"`
}

func customizationSearchEngineContentFilteringToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationSearchEngineContentFilteringBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationSearchEngineContentFilteringPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationSearchEngineContentFilteringBody{Action: p.Action.ValueString()}
	if !p.Engines.IsNull() && !p.Engines.IsUnknown() {
		var elems []gen.EnginesValue
		diags.Append(p.Engines.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationEnginesToBody(ctx, obj, diags); c != nil {
				b.Engines = append(b.Engines, *c)
			}
		}
	}
	return b
}

func customizationSearchEngineContentFilteringToState(ctx context.Context, sent, got *customizationSearchEngineContentFilteringBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	engines := b.Engines
	if engines == nil && sent != nil {
		engines = sent.Engines
	}
	var enginesValueRows []map[string]attr.Value
	if engines != nil {
		var sentEngines []customizationEnginesBody
		if sent != nil {
			sentEngines = sent.Engines
		}
		enginesPaired := pairSent(sentEngines, engines, func(e *customizationEnginesBody) string { return e.Name })
		enginesValueRows = make([]map[string]attr.Value, 0, len(engines))
		for i := range engines {
			ov := customizationEnginesToState(enginesPaired[i], &engines[i], elementTypes(attrTypes, "engines"), diags)
			enginesValueRows = append(enginesValueRows, ov.Attributes())
		}
	}
	enginesValue := objectList(ctx, attrTypes["engines"], enginesValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":  types.StringValue(b.Action),
		"engines": enginesValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ shortcuts_

type customizationShortcuts_Plan struct {
	Name           types.String `tfsdk:"name"`
	OpenInSideview types.Bool   `tfsdk:"open_in_sideview"`
	ShortcutIconId types.String `tfsdk:"shortcut_icon_id"`
	Url            types.String `tfsdk:"url"`
}

type customizationShortcuts_Body struct {
	Name           string  `json:"name"`
	OpenInSideview *bool   `json:"openInSideview,omitempty"`
	ShortcutIconId *string `json:"shortcutIconId,omitempty"`
	Url            string  `json:"url"`
}

func customizationShortcuts_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationShortcuts_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationShortcuts_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationShortcuts_Body{Name: p.Name.ValueString(), Url: p.Url.ValueString()}
	if !p.OpenInSideview.IsNull() && !p.OpenInSideview.IsUnknown() {
		v := p.OpenInSideview.ValueBool()
		b.OpenInSideview = &v
	}
	if !p.ShortcutIconId.IsNull() && !p.ShortcutIconId.IsUnknown() {
		v := p.ShortcutIconId.ValueString()
		b.ShortcutIconId = &v
	}
	return b
}

func customizationShortcuts_ToState(sent, got *customizationShortcuts_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	openInSideview := b.OpenInSideview
	if openInSideview == nil && sent != nil {
		openInSideview = sent.OpenInSideview
	}
	openInSideviewValue := types.BoolNull()
	if openInSideview != nil {
		openInSideviewValue = types.BoolValue(*openInSideview)
	}
	shortcutIconId := b.ShortcutIconId
	if shortcutIconId == nil && sent != nil {
		shortcutIconId = sent.ShortcutIconId
	}
	shortcutIconIdValue := types.StringNull()
	if shortcutIconId != nil {
		shortcutIconIdValue = types.StringValue(*shortcutIconId)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"name":             types.StringValue(b.Name),
		"open_in_sideview": openInSideviewValue,
		"shortcut_icon_id": shortcutIconIdValue,
		"url":              types.StringValue(b.Url),
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------------- sidebar

type customizationSidebarPlan struct {
	Action     types.String `tfsdk:"action"`
	Shortcuts_ types.List   `tfsdk:"shortcuts"`
}

type customizationSidebarBody struct {
	Action     string                        `json:"action"`
	Shortcuts_ []customizationShortcuts_Body `json:"shortcuts,omitempty"`
}

func customizationSidebarToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationSidebarBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationSidebarPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationSidebarBody{Action: p.Action.ValueString()}
	if !p.Shortcuts_.IsNull() && !p.Shortcuts_.IsUnknown() {
		var elems []gen.Shortcuts_Value
		diags.Append(p.Shortcuts_.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationShortcuts_ToBody(ctx, obj, diags); c != nil {
				b.Shortcuts_ = append(b.Shortcuts_, *c)
			}
		}
	}
	return b
}

func customizationSidebarToState(ctx context.Context, sent, got *customizationSidebarBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	shortcuts := b.Shortcuts_
	if shortcuts == nil && sent != nil {
		shortcuts = sent.Shortcuts_
	}
	var shortcutsValueRows []map[string]attr.Value
	if shortcuts != nil {
		var sentShortcuts_ []customizationShortcuts_Body
		if sent != nil {
			sentShortcuts_ = sent.Shortcuts_
		}
		shortcutsPaired := pairSent(sentShortcuts_, shortcuts, func(e *customizationShortcuts_Body) string { return e.Url })
		shortcutsValueRows = make([]map[string]attr.Value, 0, len(shortcuts))
		for i := range shortcuts {
			ov := customizationShortcuts_ToState(shortcutsPaired[i], &shortcuts[i], elementTypes(attrTypes, "shortcuts"), diags)
			shortcutsValueRows = append(shortcutsValueRows, ov.Attributes())
		}
	}
	shortcutsValue := objectList(ctx, attrTypes["shortcuts"], shortcutsValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":    types.StringValue(b.Action),
		"shortcuts": shortcutsValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------- web_app_icon

type customizationWebAppIconPlan struct {
	IconHash     types.String `tfsdk:"icon_hash"`
	IconUrl      types.String `tfsdk:"icon_url"`
	WebAppIconId types.String `tfsdk:"web_app_icon_id"`
}

type customizationWebAppIconBody struct {
	IconHash     *string `json:"iconHash,omitempty"`
	IconUrl      *string `json:"iconUrl,omitempty"`
	WebAppIconId *string `json:"webAppIconId,omitempty"`
}

func customizationWebAppIconToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationWebAppIconBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationWebAppIconPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationWebAppIconBody{}
	if !p.IconHash.IsNull() && !p.IconHash.IsUnknown() {
		v := p.IconHash.ValueString()
		b.IconHash = &v
	}
	if !p.IconUrl.IsNull() && !p.IconUrl.IsUnknown() {
		v := p.IconUrl.ValueString()
		b.IconUrl = &v
	}
	if !p.WebAppIconId.IsNull() && !p.WebAppIconId.IsUnknown() {
		v := p.WebAppIconId.ValueString()
		b.WebAppIconId = &v
	}
	return b
}

func customizationWebAppIconToState(sent, got *customizationWebAppIconBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	iconHash := b.IconHash
	if iconHash == nil && sent != nil {
		iconHash = sent.IconHash
	}
	iconHashValue := types.StringNull()
	if iconHash != nil {
		iconHashValue = types.StringValue(*iconHash)
	}
	iconUrl := b.IconUrl
	if iconUrl == nil && sent != nil {
		iconUrl = sent.IconUrl
	}
	iconUrlValue := types.StringNull()
	if iconUrl != nil {
		iconUrlValue = types.StringValue(*iconUrl)
	}
	webAppIconId := b.WebAppIconId
	if webAppIconId == nil && sent != nil {
		webAppIconId = sent.WebAppIconId
	}
	webAppIconIdValue := types.StringNull()
	if webAppIconId != nil {
		webAppIconIdValue = types.StringValue(*webAppIconId)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"icon_hash":       iconHashValue,
		"icon_url":        iconUrlValue,
		"web_app_icon_id": webAppIconIdValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- web_apps

type customizationWebAppsPlan struct {
	CreateDesktopShortcut types.Bool            `tfsdk:"create_desktop_shortcut"`
	DisplayName           types.String          `tfsdk:"display_name"`
	FallbackName          types.String          `tfsdk:"fallback_name"`
	InstallAsShortcut     types.Bool            `tfsdk:"install_as_shortcut"`
	LaunchContainer       types.String          `tfsdk:"launch_container"`
	Url                   types.String          `tfsdk:"url"`
	WebAppIcon            basetypes.ObjectValue `tfsdk:"web_app_icon"`
}

type customizationWebAppsBody struct {
	CreateDesktopShortcut *bool                        `json:"createDesktopShortcut,omitempty"`
	DisplayName           *string                      `json:"displayName,omitempty"`
	FallbackName          *string                      `json:"fallbackName,omitempty"`
	InstallAsShortcut     *bool                        `json:"installAsShortcut,omitempty"`
	LaunchContainer       *string                      `json:"launchContainer,omitempty"`
	Url                   string                       `json:"url"`
	WebAppIcon            *customizationWebAppIconBody `json:"webAppIcon,omitempty"`
}

func customizationWebAppsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationWebAppsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationWebAppsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationWebAppsBody{Url: p.Url.ValueString()}
	if !p.CreateDesktopShortcut.IsNull() && !p.CreateDesktopShortcut.IsUnknown() {
		v := p.CreateDesktopShortcut.ValueBool()
		b.CreateDesktopShortcut = &v
	}
	if !p.DisplayName.IsNull() && !p.DisplayName.IsUnknown() {
		v := p.DisplayName.ValueString()
		b.DisplayName = &v
	}
	if !p.FallbackName.IsNull() && !p.FallbackName.IsUnknown() {
		v := p.FallbackName.ValueString()
		b.FallbackName = &v
	}
	if !p.InstallAsShortcut.IsNull() && !p.InstallAsShortcut.IsUnknown() {
		v := p.InstallAsShortcut.ValueBool()
		b.InstallAsShortcut = &v
	}
	if !p.LaunchContainer.IsNull() && !p.LaunchContainer.IsUnknown() {
		v := p.LaunchContainer.ValueString()
		b.LaunchContainer = &v
	}
	if !p.WebAppIcon.IsNull() && !p.WebAppIcon.IsUnknown() {
		b.WebAppIcon = customizationWebAppIconToBody(ctx, p.WebAppIcon, diags)
	}
	return b
}

func customizationWebAppsToState(sent, got *customizationWebAppsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	createDesktopShortcut := b.CreateDesktopShortcut
	if createDesktopShortcut == nil && sent != nil {
		createDesktopShortcut = sent.CreateDesktopShortcut
	}
	createDesktopShortcutValue := types.BoolNull()
	if createDesktopShortcut != nil {
		createDesktopShortcutValue = types.BoolValue(*createDesktopShortcut)
	}
	displayName := b.DisplayName
	if displayName == nil && sent != nil {
		displayName = sent.DisplayName
	}
	displayNameValue := types.StringNull()
	if displayName != nil {
		displayNameValue = types.StringValue(*displayName)
	}
	fallbackName := b.FallbackName
	if fallbackName == nil && sent != nil {
		fallbackName = sent.FallbackName
	}
	fallbackNameValue := types.StringNull()
	if fallbackName != nil {
		fallbackNameValue = types.StringValue(*fallbackName)
	}
	installAsShortcut := b.InstallAsShortcut
	if installAsShortcut == nil && sent != nil {
		installAsShortcut = sent.InstallAsShortcut
	}
	installAsShortcutValue := types.BoolNull()
	if installAsShortcut != nil {
		installAsShortcutValue = types.BoolValue(*installAsShortcut)
	}
	launchContainer := b.LaunchContainer
	if launchContainer == nil && sent != nil {
		launchContainer = sent.LaunchContainer
	}
	launchContainerValue := types.StringNull()
	if launchContainer != nil {
		launchContainerValue = types.StringValue(*launchContainer)
	}
	webAppIcon := b.WebAppIcon
	if webAppIcon == nil && sent != nil {
		webAppIcon = sent.WebAppIcon
	}
	var webAppIconSent *customizationWebAppIconBody
	if sent != nil {
		webAppIconSent = sent.WebAppIcon
	}
	webAppIconValue := customizationWebAppIconToState(webAppIconSent, webAppIcon, childTypes(attrTypes, "web_app_icon"), diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"create_desktop_shortcut": createDesktopShortcutValue,
		"display_name":            displayNameValue,
		"fallback_name":           fallbackNameValue,
		"install_as_shortcut":     installAsShortcutValue,
		"launch_container":        launchContainerValue,
		"url":                     types.StringValue(b.Url),
		"web_app_icon":            webAppIconValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------- web_app_force_list

type customizationWebAppForceListPlan struct {
	WebApps types.List `tfsdk:"web_apps"`
}

type customizationWebAppForceListBody struct {
	WebApps []customizationWebAppsBody `json:"webApps"`
}

func customizationWebAppForceListToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationWebAppForceListBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationWebAppForceListPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationWebAppForceListBody{}
	if !p.WebApps.IsNull() && !p.WebApps.IsUnknown() {
		var elems []gen.WebAppsValue
		diags.Append(p.WebApps.ElementsAs(ctx, &elems, false)...)
		for _, e := range elems {
			obj, od := e.ToObjectValue(ctx)
			diags.Append(od...)
			if c := customizationWebAppsToBody(ctx, obj, diags); c != nil {
				b.WebApps = append(b.WebApps, *c)
			}
		}
	}
	return b
}

func customizationWebAppForceListToState(ctx context.Context, sent, got *customizationWebAppForceListBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	webApps := b.WebApps
	if webApps == nil && sent != nil {
		webApps = sent.WebApps
	}
	var webAppsValueRows []map[string]attr.Value
	if webApps != nil {
		var sentWebApps []customizationWebAppsBody
		if sent != nil {
			sentWebApps = sent.WebApps
		}
		webAppsPaired := pairSent(sentWebApps, webApps, func(e *customizationWebAppsBody) string { return e.Url })
		webAppsValueRows = make([]map[string]attr.Value, 0, len(webApps))
		for i := range webApps {
			ov := customizationWebAppsToState(webAppsPaired[i], &webApps[i], elementTypes(attrTypes, "web_apps"), diags)
			webAppsValueRows = append(webAppsValueRows, ov.Attributes())
		}
	}
	webAppsValue := objectList(ctx, attrTypes["web_apps"], webAppsValueRows, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"web_apps": webAppsValue,
	})
	diags.Append(d...)
	return v
}

// compactJSON removes insignificant whitespace so a value round-trips to exactly
// what jsonencode produced in configuration.
func compactJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var out bytes.Buffer
	if err := json.Compact(&out, raw); err != nil {
		return string(raw)
	}
	return out.String()
}

// -------------------------------------------------- cross_website_tracking

type customizationCrossWebsiteTrackingPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationCrossWebsiteTrackingBody struct {
	Enabled bool `json:"enabled"`
}

func customizationCrossWebsiteTrackingToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationCrossWebsiteTrackingBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationCrossWebsiteTrackingPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &customizationCrossWebsiteTrackingBody{Enabled: p.Enabled.ValueBool()}
}

func customizationCrossWebsiteTrackingToState(sent, got *customizationCrossWebsiteTrackingBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- language

type customizationLanguagePlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationLanguageBody struct {
	Enabled bool `json:"enabled"`
}

func customizationLanguageToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationLanguageBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationLanguagePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &customizationLanguageBody{Enabled: p.Enabled.ValueBool()}
}

func customizationLanguageToState(sent, got *customizationLanguageBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- policy_

type customizationPolicy_Plan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type customizationPolicy_Body struct {
	Enabled bool `json:"enabled"`
}

func customizationPolicy_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationPolicy_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationPolicy_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &customizationPolicy_Body{Enabled: p.Enabled.ValueBool()}
}

func customizationPolicy_ToState(sent, got *customizationPolicy_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------------ steps_

type customizationSteps_Plan struct {
	CrossWebsiteTracking basetypes.ObjectValue `tfsdk:"cross_website_tracking"`
	Language             basetypes.ObjectValue `tfsdk:"language"`
	Policy               basetypes.ObjectValue `tfsdk:"policy"`
}

type customizationSteps_Body struct {
	CrossWebsiteTracking *customizationCrossWebsiteTrackingBody `json:"crossWebsiteTracking,omitempty"`
	Language             *customizationLanguageBody             `json:"language,omitempty"`
	Policy               *customizationPolicy_Body              `json:"policy,omitempty"`
}

func customizationSteps_ToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationSteps_Body {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationSteps_Plan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationSteps_Body{}
	if !p.CrossWebsiteTracking.IsNull() && !p.CrossWebsiteTracking.IsUnknown() {
		b.CrossWebsiteTracking = customizationCrossWebsiteTrackingToBody(ctx, p.CrossWebsiteTracking, diags)
	}
	if !p.Language.IsNull() && !p.Language.IsUnknown() {
		b.Language = customizationLanguageToBody(ctx, p.Language, diags)
	}
	if !p.Policy.IsNull() && !p.Policy.IsUnknown() {
		b.Policy = customizationPolicy_ToBody(ctx, p.Policy, diags)
	}
	return b
}

func customizationSteps_ToState(sent, got *customizationSteps_Body, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	crossWebsiteTracking := b.CrossWebsiteTracking
	if crossWebsiteTracking == nil && sent != nil {
		crossWebsiteTracking = sent.CrossWebsiteTracking
	}
	var crossWebsiteTrackingSent *customizationCrossWebsiteTrackingBody
	if sent != nil {
		crossWebsiteTrackingSent = sent.CrossWebsiteTracking
	}
	language := b.Language
	if language == nil && sent != nil {
		language = sent.Language
	}
	var languageSent *customizationLanguageBody
	if sent != nil {
		languageSent = sent.Language
	}
	policy := b.Policy
	if policy == nil && sent != nil {
		policy = sent.Policy
	}
	var policySent *customizationPolicy_Body
	if sent != nil {
		policySent = sent.Policy
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"cross_website_tracking": customizationCrossWebsiteTrackingToState(crossWebsiteTrackingSent, crossWebsiteTracking, childTypes(attrTypes, "cross_website_tracking"), diags),
		"language":               customizationLanguageToState(languageSent, language, childTypes(attrTypes, "language"), diags),
		"policy":                 customizationPolicy_ToState(policySent, policy, childTypes(attrTypes, "policy"), diags),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------- onboarding_wizard_mobile

type customizationOnboardingWizardMobilePlan struct {
	Enabled types.Bool            `tfsdk:"enabled"`
	Steps   basetypes.ObjectValue `tfsdk:"steps"`
}

type customizationOnboardingWizardMobileBody struct {
	Enabled bool                     `json:"enabled"`
	Steps   *customizationSteps_Body `json:"steps,omitempty"`
}

func customizationOnboardingWizardMobileToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationOnboardingWizardMobileBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationOnboardingWizardMobilePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &customizationOnboardingWizardMobileBody{Enabled: p.Enabled.ValueBool()}
	if !p.Steps.IsNull() && !p.Steps.IsUnknown() {
		b.Steps = customizationSteps_ToBody(ctx, p.Steps, diags)
	}
	return b
}

func customizationOnboardingWizardMobileToState(sent, got *customizationOnboardingWizardMobileBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	steps := b.Steps
	if steps == nil && sent != nil {
		steps = sent.Steps
	}
	var stepsSent *customizationSteps_Body
	if sent != nil {
		stepsSent = sent.Steps
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"steps":   customizationSteps_ToState(stepsSent, steps, childTypes(attrTypes, "steps"), diags),
	})
	diags.Append(d...)
	return v
}
