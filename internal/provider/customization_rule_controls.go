// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_customization_rule"
)

// The customization controls tree: 48 controls in roughly 35 shapes, only 12 of
// which share one. Conventions follow security_rule_controls.go —
// <shape>Plan / <shape>Body, <shape>ToBody (plan -> payload) and <shape>ToState
// (payload + response -> state), with every field written out and API field names
// spelled in json tags.
//
// ToState takes what was sent as well as what came back, preferring the response
// and falling back to what was sent, because the API accepts fields it does not
// echo.
//
// WORK IN PROGRESS: the 12 action-only controls are wired. The remaining 36 are
// rejected by customizationControlsToBody with an explicit error rather than
// being silently dropped; see KNOWN_ISSUES.md.

// ---------------------------------------------------------------- action only

type customizationActionPlan struct {
	Action types.String `tfsdk:"action"`
}

type customizationActionBody struct {
	Action string `json:"action"`
}

func customizationActionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *customizationActionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p customizationActionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &customizationActionBody{Action: p.Action.ValueString()}
}

func customizationActionToState(sent, got *customizationActionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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

// -------------------------------------------------------------- controls body

// customizationControlsBody is the `controls` object. Every field is omitempty:
// the API takes only the controls actually configured and requires at least one
// (minProperties: 1). The GET returns the same shape, so this type is also the
// decode target for a response.
type customizationControlsBody struct {
	BuiltInDnsClient               *customizationActionBody `json:"builtInDnsClient,omitempty"`
	DesktopSharing                 *customizationActionBody `json:"desktopSharing,omitempty"`
	ForcePageRefreshOnPolicyUpdate *customizationActionBody `json:"forcePageRefreshOnPolicyUpdate,omitempty"`
	HistoryCollection              *customizationActionBody `json:"historyCollection,omitempty"`
	Incognito                      *customizationActionBody `json:"incognito,omitempty"`
	MicrosoftAutoSso               *customizationActionBody `json:"microsoftAutoSso,omitempty"`
	PageTranslationGoogleTranslate *customizationActionBody `json:"pageTranslationGoogleTranslate,omitempty"`
	RealUserMonitoring             *customizationActionBody `json:"realUserMonitoring,omitempty"`
	ReportAnIssue                  *customizationActionBody `json:"reportAnIssue,omitempty"`
	SearchSuggestions              *customizationActionBody `json:"searchSuggestions,omitempty"`
	SuggestDefaultBrowser          *customizationActionBody `json:"suggestDefaultBrowser,omitempty"`
	TrafficFlow                    *customizationActionBody `json:"trafficFlow,omitempty"`
}

// customizationControlsToBody translates the planned controls into the payload.
func customizationControlsToBody(ctx context.Context, c gen.ControlsValue, diags *diag.Diagnostics) *customizationControlsBody {
	if c.IsNull() || c.IsUnknown() {
		return nil
	}
	rejectUnsupportedCustomizationControls(ctx, c, diags)
	if diags.HasError() {
		return nil
	}
	return &customizationControlsBody{
		BuiltInDnsClient:               customizationActionToBody(ctx, c.BuiltInDnsClient, diags),
		DesktopSharing:                 customizationActionToBody(ctx, c.DesktopSharing, diags),
		ForcePageRefreshOnPolicyUpdate: customizationActionToBody(ctx, c.ForcePageRefreshOnPolicyUpdate, diags),
		HistoryCollection:              customizationActionToBody(ctx, c.HistoryCollection, diags),
		Incognito:                      customizationActionToBody(ctx, c.Incognito, diags),
		MicrosoftAutoSso:               customizationActionToBody(ctx, c.MicrosoftAutoSso, diags),
		PageTranslationGoogleTranslate: customizationActionToBody(ctx, c.PageTranslationGoogleTranslate, diags),
		RealUserMonitoring:             customizationActionToBody(ctx, c.RealUserMonitoring, diags),
		ReportAnIssue:                  customizationActionToBody(ctx, c.ReportAnIssue, diags),
		SearchSuggestions:              customizationActionToBody(ctx, c.SearchSuggestions, diags),
		SuggestDefaultBrowser:          customizationActionToBody(ctx, c.SuggestDefaultBrowser, diags),
		TrafficFlow:                    customizationActionToBody(ctx, c.TrafficFlow, diags),
	}
}

// customizationControlsToState builds state from what was sent and what came
// back, preferring the response.
func customizationControlsToState(ctx context.Context, sent, got *customizationControlsBody, diags *diag.Diagnostics) gen.ControlsValue {
	if sent == nil && got == nil {
		return gen.NewControlsValueNull()
	}
	if sent == nil {
		sent = &customizationControlsBody{}
	}
	if got == nil {
		got = &customizationControlsBody{}
	}

	attrs := map[string]attr.Value{
		"built_in_dns_client":                 customizationActionToState(sent.BuiltInDnsClient, got.BuiltInDnsClient, gen.BuiltInDnsClientValue{}.AttributeTypes(ctx), diags),
		"desktop_sharing":                     customizationActionToState(sent.DesktopSharing, got.DesktopSharing, gen.DesktopSharingValue{}.AttributeTypes(ctx), diags),
		"force_page_refresh_on_policy_update": customizationActionToState(sent.ForcePageRefreshOnPolicyUpdate, got.ForcePageRefreshOnPolicyUpdate, gen.ForcePageRefreshOnPolicyUpdateValue{}.AttributeTypes(ctx), diags),
		"history_collection":                  customizationActionToState(sent.HistoryCollection, got.HistoryCollection, gen.HistoryCollectionValue{}.AttributeTypes(ctx), diags),
		"incognito":                           customizationActionToState(sent.Incognito, got.Incognito, gen.IncognitoValue{}.AttributeTypes(ctx), diags),
		"microsoft_auto_sso":                  customizationActionToState(sent.MicrosoftAutoSso, got.MicrosoftAutoSso, gen.MicrosoftAutoSsoValue{}.AttributeTypes(ctx), diags),
		"page_translation_google_translate":   customizationActionToState(sent.PageTranslationGoogleTranslate, got.PageTranslationGoogleTranslate, gen.PageTranslationGoogleTranslateValue{}.AttributeTypes(ctx), diags),
		"real_user_monitoring":                customizationActionToState(sent.RealUserMonitoring, got.RealUserMonitoring, gen.RealUserMonitoringValue{}.AttributeTypes(ctx), diags),
		"report_an_issue":                     customizationActionToState(sent.ReportAnIssue, got.ReportAnIssue, gen.ReportAnIssueValue{}.AttributeTypes(ctx), diags),
		"search_suggestions":                  customizationActionToState(sent.SearchSuggestions, got.SearchSuggestions, gen.SearchSuggestionsValue{}.AttributeTypes(ctx), diags),
		"suggest_default_browser":             customizationActionToState(sent.SuggestDefaultBrowser, got.SuggestDefaultBrowser, gen.SuggestDefaultBrowserValue{}.AttributeTypes(ctx), diags),
		"traffic_flow":                        customizationActionToState(sent.TrafficFlow, got.TrafficFlow, gen.TrafficFlowValue{}.AttributeTypes(ctx), diags),
	}

	// Controls not yet translated stay null so they resolve to a known value.
	controlTypes := gen.ControlsValue{}.AttributeTypes(ctx)
	for name, t := range controlTypes {
		if _, done := attrs[name]; done {
			continue
		}
		ot, ok := t.(basetypes.ObjectType)
		if !ok {
			diags.AddError("Error reading Customization Rule", "controls."+name+" is not an object type")
			continue
		}
		attrs[name] = types.ObjectNull(ot.AttrTypes)
	}

	v, d := gen.NewControlsValue(controlTypes, attrs)
	diags.Append(d...)
	return v
}
