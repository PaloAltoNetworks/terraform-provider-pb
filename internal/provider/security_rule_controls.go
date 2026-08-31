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

// Every control shape has three types and two conversions:
//
//	<shape>Plan     decoded from the plan; framework types, so it can hold unknown
//	<shape>Body     the JSON the API exchanges; plain Go types with json tags
//	<shape>ToBody   plan -> request body
//	<shape>ToState  request body + response -> Terraform state
//
// Plan and Body are separate because every control is Optional+Computed: one the
// practitioner did not configure is unknown in the plan, and unknown does not fit
// a string or []string.
//
// ToState takes both what was sent and what came back, preferring the response
// field by field and falling back to what was sent. The API accepts fields it
// never echoes — allowedPrinters.allowSaveAsPdf is one — and building state from
// the response alone would null them, failing the apply with "provider produced
// inconsistent result".
//
// API field names are written out in json tags. Re-camelising the attribute name
// is wrong for javaScriptV8JitAndWebAssembly, and the API ignores an unrecognised
// field rather than rejecting it, so a wrong name silently drops the control.
//
// The five controls with nested lists or a variant union are in
// security_rule_controls_nested.go; the 63-way mapping is in
// security_rule_controls_map.go.

// ---------------------------------------------------------------- action only

type actionPlan struct {
	Action types.String `tfsdk:"action"`
}

type actionBody struct {
	Action string `json:"action"`
}

func actionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *actionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p actionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &actionBody{Action: p.Action.ValueString()}
}

func actionToState(sent, got *actionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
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

// ---------------------------------------------------- action + excludedDomains

type excludedDomainsPlan struct {
	Action          types.String `tfsdk:"action"`
	ExcludedDomains types.List   `tfsdk:"excluded_domains"`
}

type excludedDomainsBody struct {
	Action          string   `json:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty"`
}

func excludedDomainsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *excludedDomainsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p excludedDomainsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &excludedDomainsBody{Action: p.Action.ValueString()}
	if !p.ExcludedDomains.IsNull() && !p.ExcludedDomains.IsUnknown() {
		diags.Append(p.ExcludedDomains.ElementsAs(ctx, &b.ExcludedDomains, false)...)
	}
	return b
}

func excludedDomainsToState(sent, got *excludedDomainsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	excluded := b.ExcludedDomains
	if excluded == nil && sent != nil {
		excluded = sent.ExcludedDomains
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":           types.StringValue(b.Action),
		"excluded_domains": stringsToState(excluded, diags),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------- action + includedDomains

type includedDomainsPlan struct {
	Action          types.String `tfsdk:"action"`
	IncludedDomains types.List   `tfsdk:"included_domains"`
}

type includedDomainsBody struct {
	Action          string   `json:"action"`
	IncludedDomains []string `json:"includedDomains,omitempty"`
}

func includedDomainsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *includedDomainsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p includedDomainsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &includedDomainsBody{Action: p.Action.ValueString()}
	if !p.IncludedDomains.IsNull() && !p.IncludedDomains.IsUnknown() {
		diags.Append(p.IncludedDomains.ElementsAs(ctx, &b.IncludedDomains, false)...)
	}
	return b
}

func includedDomainsToState(sent, got *includedDomainsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	included := b.IncludedDomains
	if included == nil && sent != nil {
		included = sent.IncludedDomains
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":           types.StringValue(b.Action),
		"included_domains": stringsToState(included, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ allowed_printers

type allowedPrintersPlan struct {
	Action          types.String `tfsdk:"action"`
	AllowSaveAsPdf  types.Bool   `tfsdk:"allow_save_as_pdf"`
	AllowedPrinters types.List   `tfsdk:"allowed_printers"`
}

type allowedPrintersBody struct {
	Action          string   `json:"action"`
	AllowSaveAsPdf  *bool    `json:"allowSaveAsPdf,omitempty"`
	AllowedPrinters []string `json:"allowedPrinters,omitempty"`
}

func allowedPrintersToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *allowedPrintersBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p allowedPrintersPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &allowedPrintersBody{Action: p.Action.ValueString()}
	if !p.AllowSaveAsPdf.IsNull() && !p.AllowSaveAsPdf.IsUnknown() {
		v := p.AllowSaveAsPdf.ValueBool()
		b.AllowSaveAsPdf = &v
	}
	if !p.AllowedPrinters.IsNull() && !p.AllowedPrinters.IsUnknown() {
		diags.Append(p.AllowedPrinters.ElementsAs(ctx, &b.AllowedPrinters, false)...)
	}
	return b
}

func allowedPrintersToState(sent, got *allowedPrintersBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	// The GET returns only {action}; allowSaveAsPdf is accepted but never echoed.
	saveAsPdf := b.AllowSaveAsPdf
	if saveAsPdf == nil && sent != nil {
		saveAsPdf = sent.AllowSaveAsPdf
	}
	printers := b.AllowedPrinters
	if printers == nil && sent != nil {
		printers = sent.AllowedPrinters
	}

	saveAsPdfValue := types.BoolNull()
	if saveAsPdf != nil {
		saveAsPdfValue = types.BoolValue(*saveAsPdf)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":            types.StringValue(b.Action),
		"allow_save_as_pdf": saveAsPdfValue,
		"allowed_printers":  stringsToState(printers, diags),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------- block_extensions_by_permissions

type blockExtensionsByPermissionsPlan struct {
	Action             types.String `tfsdk:"action"`
	BlockedPermissions types.List   `tfsdk:"blocked_permissions"`
}

type blockExtensionsByPermissionsBody struct {
	Action             string   `json:"action"`
	BlockedPermissions []string `json:"blockedPermissions,omitempty"`
}

func blockExtensionsByPermissionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *blockExtensionsByPermissionsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p blockExtensionsByPermissionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &blockExtensionsByPermissionsBody{Action: p.Action.ValueString()}
	if !p.BlockedPermissions.IsNull() && !p.BlockedPermissions.IsUnknown() {
		diags.Append(p.BlockedPermissions.ElementsAs(ctx, &b.BlockedPermissions, false)...)
	}
	return b
}

func blockExtensionsByPermissionsToState(sent, got *blockExtensionsByPermissionsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	permissions := b.BlockedPermissions
	if permissions == nil && sent != nil {
		permissions = sent.BlockedPermissions
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":              types.StringValue(b.Action),
		"blocked_permissions": stringsToState(permissions, diags),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- browser_lock

type browserLockPlan struct {
	Action             types.String `tfsdk:"action"`
	IdleTimeoutMinutes types.Int64  `tfsdk:"idle_timeout_minutes"`
}

type browserLockBody struct {
	Action             string `json:"action"`
	IdleTimeoutMinutes *int64 `json:"idleTimeoutMinutes,omitempty"`
}

func browserLockToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *browserLockBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p browserLockPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &browserLockBody{Action: p.Action.ValueString()}
	if !p.IdleTimeoutMinutes.IsNull() && !p.IdleTimeoutMinutes.IsUnknown() {
		v := p.IdleTimeoutMinutes.ValueInt64()
		b.IdleTimeoutMinutes = &v
	}
	return b
}

func browserLockToState(sent, got *browserLockBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	idle := b.IdleTimeoutMinutes
	if idle == nil && sent != nil {
		idle = sent.IdleTimeoutMinutes
	}
	idleValue := types.Int64Null()
	if idle != nil {
		idleValue = types.Int64Value(*idle)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":               types.StringValue(b.Action),
		"idle_timeout_minutes": idleValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- browser_self_protection

type browserSelfProtectionPlan struct {
	Action      types.String `tfsdk:"action"`
	Enforcement types.String `tfsdk:"enforcement"`
}

type browserSelfProtectionBody struct {
	Action      string  `json:"action"`
	Enforcement *string `json:"enforcement,omitempty"`
}

func browserSelfProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *browserSelfProtectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p browserSelfProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &browserSelfProtectionBody{Action: p.Action.ValueString()}
	if !p.Enforcement.IsNull() && !p.Enforcement.IsUnknown() {
		v := p.Enforcement.ValueString()
		b.Enforcement = &v
	}
	return b
}

func browserSelfProtectionToState(sent, got *browserSelfProtectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	enforcement := b.Enforcement
	if enforcement == nil && sent != nil {
		enforcement = sent.Enforcement
	}
	enforcementValue := types.StringNull()
	if enforcement != nil {
		enforcementValue = types.StringValue(*enforcement)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":      types.StringValue(b.Action),
		"enforcement": enforcementValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- concurrent_number_of_devices

type concurrentNumberOfDevicesPlan struct {
	Action            types.String `tfsdk:"action"`
	LimitMode         types.String `tfsdk:"limit_mode"`
	MaxDesktopDevices types.Int64  `tfsdk:"max_desktop_devices"`
	MaxMobileDevices  types.Int64  `tfsdk:"max_mobile_devices"`
	MaxTotalDevices   types.Int64  `tfsdk:"max_total_devices"`
}

type concurrentNumberOfDevicesBody struct {
	Action            string  `json:"action"`
	LimitMode         *string `json:"limitMode,omitempty"`
	MaxDesktopDevices *int64  `json:"maxDesktopDevices,omitempty"`
	MaxMobileDevices  *int64  `json:"maxMobileDevices,omitempty"`
	MaxTotalDevices   *int64  `json:"maxTotalDevices,omitempty"`
}

func concurrentNumberOfDevicesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *concurrentNumberOfDevicesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p concurrentNumberOfDevicesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &concurrentNumberOfDevicesBody{Action: p.Action.ValueString()}
	if !p.LimitMode.IsNull() && !p.LimitMode.IsUnknown() {
		v := p.LimitMode.ValueString()
		b.LimitMode = &v
	}
	if !p.MaxDesktopDevices.IsNull() && !p.MaxDesktopDevices.IsUnknown() {
		v := p.MaxDesktopDevices.ValueInt64()
		b.MaxDesktopDevices = &v
	}
	if !p.MaxMobileDevices.IsNull() && !p.MaxMobileDevices.IsUnknown() {
		v := p.MaxMobileDevices.ValueInt64()
		b.MaxMobileDevices = &v
	}
	if !p.MaxTotalDevices.IsNull() && !p.MaxTotalDevices.IsUnknown() {
		v := p.MaxTotalDevices.ValueInt64()
		b.MaxTotalDevices = &v
	}
	return b
}

func concurrentNumberOfDevicesToState(sent, got *concurrentNumberOfDevicesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	limitMode := b.LimitMode
	if limitMode == nil && sent != nil {
		limitMode = sent.LimitMode
	}
	maxDesktop := b.MaxDesktopDevices
	if maxDesktop == nil && sent != nil {
		maxDesktop = sent.MaxDesktopDevices
	}
	maxMobile := b.MaxMobileDevices
	if maxMobile == nil && sent != nil {
		maxMobile = sent.MaxMobileDevices
	}
	maxTotal := b.MaxTotalDevices
	if maxTotal == nil && sent != nil {
		maxTotal = sent.MaxTotalDevices
	}

	limitModeValue := types.StringNull()
	if limitMode != nil {
		limitModeValue = types.StringValue(*limitMode)
	}
	maxDesktopValue := types.Int64Null()
	if maxDesktop != nil {
		maxDesktopValue = types.Int64Value(*maxDesktop)
	}
	maxMobileValue := types.Int64Null()
	if maxMobile != nil {
		maxMobileValue = types.Int64Value(*maxMobile)
	}
	maxTotalValue := types.Int64Null()
	if maxTotal != nil {
		maxTotalValue = types.Int64Value(*maxTotal)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":              types.StringValue(b.Action),
		"limit_mode":          limitModeValue,
		"max_desktop_devices": maxDesktopValue,
		"max_mobile_devices":  maxMobileValue,
		"max_total_devices":   maxTotalValue,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------------- cookies

type cookiesPlan struct {
	Action          types.String `tfsdk:"action"`
	ExcludedDomains types.List   `tfsdk:"excluded_domains"`
	IncludedDomains types.List   `tfsdk:"included_domains"`
}

type cookiesBody struct {
	Action          string   `json:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty"`
	IncludedDomains []string `json:"includedDomains,omitempty"`
}

func cookiesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *cookiesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p cookiesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &cookiesBody{Action: p.Action.ValueString()}
	if !p.ExcludedDomains.IsNull() && !p.ExcludedDomains.IsUnknown() {
		diags.Append(p.ExcludedDomains.ElementsAs(ctx, &b.ExcludedDomains, false)...)
	}
	if !p.IncludedDomains.IsNull() && !p.IncludedDomains.IsUnknown() {
		diags.Append(p.IncludedDomains.ElementsAs(ctx, &b.IncludedDomains, false)...)
	}
	return b
}

func cookiesToState(sent, got *cookiesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	excluded := b.ExcludedDomains
	if excluded == nil && sent != nil {
		excluded = sent.ExcludedDomains
	}
	included := b.IncludedDomains
	if included == nil && sent != nil {
		included = sent.IncludedDomains
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":           types.StringValue(b.Action),
		"excluded_domains": stringsToState(excluded, diags),
		"included_domains": stringsToState(included, diags),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- dns_over_https

type dnsOverHttpsPlan struct {
	Action                  types.String `tfsdk:"action"`
	AdnsEnabled             types.Bool   `tfsdk:"adns_enabled"`
	DisableBuiltInDnsClient types.Bool   `tfsdk:"disable_built_in_dns_client"`
	FailureMode             types.String `tfsdk:"failure_mode"`
	HostsFileProtection     types.Bool   `tfsdk:"hosts_file_protection"`
	ResolverUrl             types.String `tfsdk:"resolver_url"`
}

type dnsOverHttpsBody struct {
	Action                  string  `json:"action"`
	AdnsEnabled             *bool   `json:"adnsEnabled,omitempty"`
	DisableBuiltInDnsClient *bool   `json:"disableBuiltInDnsClient,omitempty"`
	FailureMode             *string `json:"failureMode,omitempty"`
	HostsFileProtection     *bool   `json:"hostsFileProtection,omitempty"`
	ResolverUrl             *string `json:"resolverUrl,omitempty"`
}

func dnsOverHttpsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *dnsOverHttpsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p dnsOverHttpsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &dnsOverHttpsBody{Action: p.Action.ValueString()}
	if !p.AdnsEnabled.IsNull() && !p.AdnsEnabled.IsUnknown() {
		v := p.AdnsEnabled.ValueBool()
		b.AdnsEnabled = &v
	}
	if !p.DisableBuiltInDnsClient.IsNull() && !p.DisableBuiltInDnsClient.IsUnknown() {
		v := p.DisableBuiltInDnsClient.ValueBool()
		b.DisableBuiltInDnsClient = &v
	}
	if !p.FailureMode.IsNull() && !p.FailureMode.IsUnknown() {
		v := p.FailureMode.ValueString()
		b.FailureMode = &v
	}
	if !p.HostsFileProtection.IsNull() && !p.HostsFileProtection.IsUnknown() {
		v := p.HostsFileProtection.ValueBool()
		b.HostsFileProtection = &v
	}
	if !p.ResolverUrl.IsNull() && !p.ResolverUrl.IsUnknown() {
		v := p.ResolverUrl.ValueString()
		b.ResolverUrl = &v
	}
	return b
}

func dnsOverHttpsToState(sent, got *dnsOverHttpsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	adns := b.AdnsEnabled
	if adns == nil && sent != nil {
		adns = sent.AdnsEnabled
	}
	failureMode := b.FailureMode
	if failureMode == nil && sent != nil {
		failureMode = sent.FailureMode
	}
	disableBuiltInDnsClient := b.DisableBuiltInDnsClient
	if disableBuiltInDnsClient == nil && sent != nil {
		disableBuiltInDnsClient = sent.DisableBuiltInDnsClient
	}
	hostsFileProtection := b.HostsFileProtection
	if hostsFileProtection == nil && sent != nil {
		hostsFileProtection = sent.HostsFileProtection
	}
	resolverUrl := b.ResolverUrl
	if resolverUrl == nil && sent != nil {
		resolverUrl = sent.ResolverUrl
	}

	adnsValue := types.BoolNull()
	if adns != nil {
		adnsValue = types.BoolValue(*adns)
	}
	failureModeValue := types.StringNull()
	if failureMode != nil {
		failureModeValue = types.StringValue(*failureMode)
	}
	resolverUrlValue := types.StringNull()
	if resolverUrl != nil {
		resolverUrlValue = types.StringValue(*resolverUrl)
	}

	disableBuiltInDnsClientValue := types.BoolNull()
	if disableBuiltInDnsClient != nil {
		disableBuiltInDnsClientValue = types.BoolValue(*disableBuiltInDnsClient)
	}
	hostsFileProtectionValue := types.BoolNull()
	if hostsFileProtection != nil {
		hostsFileProtectionValue = types.BoolValue(*hostsFileProtection)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                      types.StringValue(b.Action),
		"adns_enabled":                adnsValue,
		"disable_built_in_dns_client": disableBuiltInDnsClientValue,
		"failure_mode":                failureModeValue,
		"hosts_file_protection":       hostsFileProtectionValue,
		"resolver_url":                resolverUrlValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------- enhanced_tracking_protection

type enhancedTrackingProtectionPlan struct {
	Action         types.String `tfsdk:"action"`
	ExcludeDomains types.List   `tfsdk:"exclude_domains"`
}

type enhancedTrackingProtectionBody struct {
	Action         string   `json:"action"`
	ExcludeDomains []string `json:"excludeDomains,omitempty"`
}

func enhancedTrackingProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *enhancedTrackingProtectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p enhancedTrackingProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &enhancedTrackingProtectionBody{Action: p.Action.ValueString()}
	if !p.ExcludeDomains.IsNull() && !p.ExcludeDomains.IsUnknown() {
		diags.Append(p.ExcludeDomains.ElementsAs(ctx, &b.ExcludeDomains, false)...)
	}
	return b
}

func enhancedTrackingProtectionToState(sent, got *enhancedTrackingProtectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	exclude := b.ExcludeDomains
	if exclude == nil && sent != nil {
		exclude = sent.ExcludeDomains
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":          types.StringValue(b.Action),
		"exclude_domains": stringsToState(exclude, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ flush_browser_data

type flushBrowserDataPlan struct {
	Action        types.String `tfsdk:"action"`
	DataTypes     types.List   `tfsdk:"data_types"`
	IntervalHours types.Int64  `tfsdk:"interval_hours"`
	Trigger       types.String `tfsdk:"trigger"`
}

type flushBrowserDataBody struct {
	Action        string   `json:"action"`
	DataTypes     []string `json:"dataTypes,omitempty"`
	IntervalHours *int64   `json:"intervalHours,omitempty"`
	Trigger       *string  `json:"trigger,omitempty"`
}

func flushBrowserDataToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *flushBrowserDataBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p flushBrowserDataPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &flushBrowserDataBody{Action: p.Action.ValueString()}
	if !p.DataTypes.IsNull() && !p.DataTypes.IsUnknown() {
		diags.Append(p.DataTypes.ElementsAs(ctx, &b.DataTypes, false)...)
	}
	if !p.IntervalHours.IsNull() && !p.IntervalHours.IsUnknown() {
		v := p.IntervalHours.ValueInt64()
		b.IntervalHours = &v
	}
	if !p.Trigger.IsNull() && !p.Trigger.IsUnknown() {
		v := p.Trigger.ValueString()
		b.Trigger = &v
	}
	return b
}

func flushBrowserDataToState(sent, got *flushBrowserDataBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	dataTypes := b.DataTypes
	if dataTypes == nil && sent != nil {
		dataTypes = sent.DataTypes
	}
	interval := b.IntervalHours
	if interval == nil && sent != nil {
		interval = sent.IntervalHours
	}
	trigger := b.Trigger
	if trigger == nil && sent != nil {
		trigger = sent.Trigger
	}

	intervalValue := types.Int64Null()
	if interval != nil {
		intervalValue = types.Int64Value(*interval)
	}
	triggerValue := types.StringNull()
	if trigger != nil {
		triggerValue = types.StringValue(*trigger)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":         types.StringValue(b.Action),
		"data_types":     stringsToState(dataTypes, diags),
		"interval_hours": intervalValue,
		"trigger":        triggerValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------------- force_https

type forceHttpsPlan struct {
	Action          types.String `tfsdk:"action"`
	BlockBypass     types.Bool   `tfsdk:"block_bypass"`
	ExcludedDomains types.List   `tfsdk:"excluded_domains"`
}

type forceHttpsBody struct {
	Action          string   `json:"action"`
	BlockBypass     *bool    `json:"blockBypass,omitempty"`
	ExcludedDomains []string `json:"excludedDomains,omitempty"`
}

func forceHttpsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *forceHttpsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p forceHttpsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &forceHttpsBody{Action: p.Action.ValueString()}
	if !p.BlockBypass.IsNull() && !p.BlockBypass.IsUnknown() {
		v := p.BlockBypass.ValueBool()
		b.BlockBypass = &v
	}
	if !p.ExcludedDomains.IsNull() && !p.ExcludedDomains.IsUnknown() {
		diags.Append(p.ExcludedDomains.ElementsAs(ctx, &b.ExcludedDomains, false)...)
	}
	return b
}

func forceHttpsToState(sent, got *forceHttpsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	blockBypass := b.BlockBypass
	if blockBypass == nil && sent != nil {
		blockBypass = sent.BlockBypass
	}
	excluded := b.ExcludedDomains
	if excluded == nil && sent != nil {
		excluded = sent.ExcludedDomains
	}

	blockBypassValue := types.BoolNull()
	if blockBypass != nil {
		blockBypassValue = types.BoolValue(*blockBypass)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":           types.StringValue(b.Action),
		"block_bypass":     blockBypassValue,
		"excluded_domains": stringsToState(excluded, diags),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- keylogging_protection

type keyloggingProtectionPlan struct {
	Action                types.String `tfsdk:"action"`
	PreventSimulatedInput types.Bool   `tfsdk:"prevent_simulated_input"`
}

type keyloggingProtectionBody struct {
	Action                string `json:"action"`
	PreventSimulatedInput *bool  `json:"preventSimulatedInput,omitempty"`
}

func keyloggingProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *keyloggingProtectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p keyloggingProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &keyloggingProtectionBody{Action: p.Action.ValueString()}
	if !p.PreventSimulatedInput.IsNull() && !p.PreventSimulatedInput.IsUnknown() {
		v := p.PreventSimulatedInput.ValueBool()
		b.PreventSimulatedInput = &v
	}
	return b
}

func keyloggingProtectionToState(sent, got *keyloggingProtectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	prevent := b.PreventSimulatedInput
	if prevent == nil && sent != nil {
		prevent = sent.PreventSimulatedInput
	}
	preventValue := types.BoolNull()
	if prevent != nil {
		preventValue = types.BoolValue(*prevent)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                  types.StringValue(b.Action),
		"prevent_simulated_input": preventValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------- legacy_password_manager

type legacyPasswordManagerPlan struct {
	Action                    types.String `tfsdk:"action"`
	DisablePasswordExport     types.Bool   `tfsdk:"disable_password_export"`
	MfaPromptFrequencyMinutes types.Int64  `tfsdk:"mfa_prompt_frequency_minutes"`
	MfaRequired               types.Bool   `tfsdk:"mfa_required"`
	UsePersonalStore          types.Bool   `tfsdk:"use_personal_store"`
	UseVaultStore             types.Bool   `tfsdk:"use_vault_store"`
	VaultPermissions          types.String `tfsdk:"vault_permissions"`
}

type legacyPasswordManagerBody struct {
	Action                    string  `json:"action"`
	DisablePasswordExport     *bool   `json:"disablePasswordExport,omitempty"`
	MfaPromptFrequencyMinutes *int64  `json:"mfaPromptFrequencyMinutes,omitempty"`
	MfaRequired               *bool   `json:"mfaRequired,omitempty"`
	UsePersonalStore          *bool   `json:"usePersonalStore,omitempty"`
	UseVaultStore             *bool   `json:"useVaultStore,omitempty"`
	VaultPermissions          *string `json:"vaultPermissions,omitempty"`
}

func legacyPasswordManagerToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *legacyPasswordManagerBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p legacyPasswordManagerPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &legacyPasswordManagerBody{Action: p.Action.ValueString()}
	if !p.DisablePasswordExport.IsNull() && !p.DisablePasswordExport.IsUnknown() {
		v := p.DisablePasswordExport.ValueBool()
		b.DisablePasswordExport = &v
	}
	if !p.MfaPromptFrequencyMinutes.IsNull() && !p.MfaPromptFrequencyMinutes.IsUnknown() {
		v := p.MfaPromptFrequencyMinutes.ValueInt64()
		b.MfaPromptFrequencyMinutes = &v
	}
	if !p.MfaRequired.IsNull() && !p.MfaRequired.IsUnknown() {
		v := p.MfaRequired.ValueBool()
		b.MfaRequired = &v
	}
	if !p.UsePersonalStore.IsNull() && !p.UsePersonalStore.IsUnknown() {
		v := p.UsePersonalStore.ValueBool()
		b.UsePersonalStore = &v
	}
	if !p.UseVaultStore.IsNull() && !p.UseVaultStore.IsUnknown() {
		v := p.UseVaultStore.ValueBool()
		b.UseVaultStore = &v
	}
	if !p.VaultPermissions.IsNull() && !p.VaultPermissions.IsUnknown() {
		v := p.VaultPermissions.ValueString()
		b.VaultPermissions = &v
	}
	return b
}

func legacyPasswordManagerToState(sent, got *legacyPasswordManagerBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	disableExport := b.DisablePasswordExport
	if disableExport == nil && sent != nil {
		disableExport = sent.DisablePasswordExport
	}
	mfaFreq := b.MfaPromptFrequencyMinutes
	if mfaFreq == nil && sent != nil {
		mfaFreq = sent.MfaPromptFrequencyMinutes
	}
	mfaRequired := b.MfaRequired
	if mfaRequired == nil && sent != nil {
		mfaRequired = sent.MfaRequired
	}
	personalStore := b.UsePersonalStore
	if personalStore == nil && sent != nil {
		personalStore = sent.UsePersonalStore
	}
	vaultStore := b.UseVaultStore
	if vaultStore == nil && sent != nil {
		vaultStore = sent.UseVaultStore
	}
	vaultPermissions := b.VaultPermissions
	if vaultPermissions == nil && sent != nil {
		vaultPermissions = sent.VaultPermissions
	}

	disableExportValue := types.BoolNull()
	if disableExport != nil {
		disableExportValue = types.BoolValue(*disableExport)
	}
	mfaFreqValue := types.Int64Null()
	if mfaFreq != nil {
		mfaFreqValue = types.Int64Value(*mfaFreq)
	}
	mfaRequiredValue := types.BoolNull()
	if mfaRequired != nil {
		mfaRequiredValue = types.BoolValue(*mfaRequired)
	}
	personalStoreValue := types.BoolNull()
	if personalStore != nil {
		personalStoreValue = types.BoolValue(*personalStore)
	}
	vaultStoreValue := types.BoolNull()
	if vaultStore != nil {
		vaultStoreValue = types.BoolValue(*vaultStore)
	}
	vaultPermissionsValue := types.StringNull()
	if vaultPermissions != nil {
		vaultPermissionsValue = types.StringValue(*vaultPermissions)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                       types.StringValue(b.Action),
		"disable_password_export":      disableExportValue,
		"mfa_prompt_frequency_minutes": mfaFreqValue,
		"mfa_required":                 mfaRequiredValue,
		"use_personal_store":           personalStoreValue,
		"use_vault_store":              vaultStoreValue,
		"vault_permissions":            vaultPermissionsValue,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------- local_network_access_restrictions

type localNetworkAccessRestrictionsPlan struct {
	Action    types.String `tfsdk:"action"`
	AllowList types.List   `tfsdk:"allow_list"`
	BlockList types.List   `tfsdk:"block_list"`
}

type localNetworkAccessRestrictionsBody struct {
	Action    string   `json:"action"`
	AllowList []string `json:"allowList,omitempty"`
	BlockList []string `json:"blockList,omitempty"`
}

func localNetworkAccessRestrictionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *localNetworkAccessRestrictionsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p localNetworkAccessRestrictionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &localNetworkAccessRestrictionsBody{Action: p.Action.ValueString()}
	if !p.AllowList.IsNull() && !p.AllowList.IsUnknown() {
		diags.Append(p.AllowList.ElementsAs(ctx, &b.AllowList, false)...)
	}
	if !p.BlockList.IsNull() && !p.BlockList.IsUnknown() {
		diags.Append(p.BlockList.ElementsAs(ctx, &b.BlockList, false)...)
	}
	return b
}

func localNetworkAccessRestrictionsToState(sent, got *localNetworkAccessRestrictionsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	allow := b.AllowList
	if allow == nil && sent != nil {
		allow = sent.AllowList
	}
	block := b.BlockList
	if block == nil && sent != nil {
		block = sent.BlockList
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":     types.StringValue(b.Action),
		"allow_list": stringsToState(allow, diags),
		"block_list": stringsToState(block, diags),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------- open_links_in_external_apps

type openLinksInExternalAppsPlan struct {
	Action      types.String `tfsdk:"action"`
	AllowedApps types.List   `tfsdk:"allowed_apps"`
}

type openLinksInExternalAppsBody struct {
	Action      string   `json:"action"`
	AllowedApps []string `json:"allowedApps,omitempty"`
}

func openLinksInExternalAppsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *openLinksInExternalAppsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p openLinksInExternalAppsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &openLinksInExternalAppsBody{Action: p.Action.ValueString()}
	if !p.AllowedApps.IsNull() && !p.AllowedApps.IsUnknown() {
		diags.Append(p.AllowedApps.ElementsAs(ctx, &b.AllowedApps, false)...)
	}
	return b
}

func openLinksInExternalAppsToState(sent, got *openLinksInExternalAppsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	apps := b.AllowedApps
	if apps == nil && sent != nil {
		apps = sent.AllowedApps
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":       types.StringValue(b.Action),
		"allowed_apps": stringsToState(apps, diags),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- password_manager

type passwordManagerPlan struct {
	Action                    types.String `tfsdk:"action"`
	MfaPromptFrequencyMinutes types.Int64  `tfsdk:"mfa_prompt_frequency_minutes"`
	MfaRequired               types.Bool   `tfsdk:"mfa_required"`
	SharingEnabled            types.Bool   `tfsdk:"sharing_enabled"`
}

type passwordManagerBody struct {
	Action                    string `json:"action"`
	MfaPromptFrequencyMinutes *int64 `json:"mfaPromptFrequencyMinutes,omitempty"`
	MfaRequired               *bool  `json:"mfaRequired,omitempty"`
	SharingEnabled            *bool  `json:"sharingEnabled,omitempty"`
}

func passwordManagerToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *passwordManagerBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p passwordManagerPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &passwordManagerBody{Action: p.Action.ValueString()}
	if !p.MfaPromptFrequencyMinutes.IsNull() && !p.MfaPromptFrequencyMinutes.IsUnknown() {
		v := p.MfaPromptFrequencyMinutes.ValueInt64()
		b.MfaPromptFrequencyMinutes = &v
	}
	if !p.MfaRequired.IsNull() && !p.MfaRequired.IsUnknown() {
		v := p.MfaRequired.ValueBool()
		b.MfaRequired = &v
	}
	if !p.SharingEnabled.IsNull() && !p.SharingEnabled.IsUnknown() {
		v := p.SharingEnabled.ValueBool()
		b.SharingEnabled = &v
	}
	return b
}

func passwordManagerToState(sent, got *passwordManagerBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	mfaFreq := b.MfaPromptFrequencyMinutes
	if mfaFreq == nil && sent != nil {
		mfaFreq = sent.MfaPromptFrequencyMinutes
	}
	mfaRequired := b.MfaRequired
	if mfaRequired == nil && sent != nil {
		mfaRequired = sent.MfaRequired
	}
	sharing := b.SharingEnabled
	if sharing == nil && sent != nil {
		sharing = sent.SharingEnabled
	}

	mfaFreqValue := types.Int64Null()
	if mfaFreq != nil {
		mfaFreqValue = types.Int64Value(*mfaFreq)
	}
	mfaRequiredValue := types.BoolNull()
	if mfaRequired != nil {
		mfaRequiredValue = types.BoolValue(*mfaRequired)
	}
	sharingValue := types.BoolNull()
	if sharing != nil {
		sharingValue = types.BoolValue(*sharing)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":                       types.StringValue(b.Action),
		"mfa_prompt_frequency_minutes": mfaFreqValue,
		"mfa_required":                 mfaRequiredValue,
		"sharing_enabled":              sharingValue,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------------- session_refresh

type sessionRefreshPlan struct {
	Action             types.String `tfsdk:"action"`
	InactivityTimeout  types.String `tfsdk:"inactivity_timeout"`
	MaxSessionDuration types.String `tfsdk:"max_session_duration"`
	OnBrowserClosed    types.Bool   `tfsdk:"on_browser_closed"`
}

type sessionRefreshBody struct {
	Action             string  `json:"action"`
	InactivityTimeout  *string `json:"inactivityTimeout,omitempty"`
	MaxSessionDuration *string `json:"maxSessionDuration,omitempty"`
	OnBrowserClosed    *bool   `json:"onBrowserClosed,omitempty"`
}

func sessionRefreshToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *sessionRefreshBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p sessionRefreshPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &sessionRefreshBody{Action: p.Action.ValueString()}
	if !p.InactivityTimeout.IsNull() && !p.InactivityTimeout.IsUnknown() {
		v := p.InactivityTimeout.ValueString()
		b.InactivityTimeout = &v
	}
	if !p.MaxSessionDuration.IsNull() && !p.MaxSessionDuration.IsUnknown() {
		v := p.MaxSessionDuration.ValueString()
		b.MaxSessionDuration = &v
	}
	if !p.OnBrowserClosed.IsNull() && !p.OnBrowserClosed.IsUnknown() {
		v := p.OnBrowserClosed.ValueBool()
		b.OnBrowserClosed = &v
	}
	return b
}

func sessionRefreshToState(sent, got *sessionRefreshBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	inactivity := b.InactivityTimeout
	if inactivity == nil && sent != nil {
		inactivity = sent.InactivityTimeout
	}
	maxDuration := b.MaxSessionDuration
	if maxDuration == nil && sent != nil {
		maxDuration = sent.MaxSessionDuration
	}
	onClosed := b.OnBrowserClosed
	if onClosed == nil && sent != nil {
		onClosed = sent.OnBrowserClosed
	}

	inactivityValue := types.StringNull()
	if inactivity != nil {
		inactivityValue = types.StringValue(*inactivity)
	}
	maxDurationValue := types.StringNull()
	if maxDuration != nil {
		maxDurationValue = types.StringValue(*maxDuration)
	}
	onClosedValue := types.BoolNull()
	if onClosed != nil {
		onClosedValue = types.BoolValue(*onClosed)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":               types.StringValue(b.Action),
		"inactivity_timeout":   inactivityValue,
		"max_session_duration": maxDurationValue,
		"on_browser_closed":    onClosedValue,
	})
	diags.Append(d...)
	return v
}
