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

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
)

// The controls tree is translated with two types per shape:
//
//	<shape>Plan — decoded from the plan; framework types, so it can hold unknown
//	<shape>Body — the JSON the API exchanges; plain Go types with json tags
//
// One struct cannot do both. Every control is Optional+Computed, so one the
// practitioner did not configure is unknown in the plan, and unknown does not fit
// a string or []string. The Body types serve both directions: the GET returns the
// same SecurityControls object a POST sends, so they are also the decode target
// for a response.
//
// 42 of the 63 controls share three shapes ({action}, {action, excludedDomains},
// {action, includedDomains}); the remaining 21 are one-offs.
//
// API field names are written out in json tags rather than derived from the
// attribute name. Re-camelising is wrong for javaScriptV8JitAndWebAssembly here,
// and elsewhere in the spec for macOS, SIP, profilePictureURL and others — and the
// API ignores an unrecognised field rather than rejecting it, so a wrong name
// silently drops the control.

// --- decode helpers -------------------------------------------------------
//
// Unexported and local to this file: every one has dozens of call sites below.

func isKnown(o basetypes.ObjectValue) bool { return !o.IsNull() && !o.IsUnknown() }

func strPtr(s types.String) *string {
	if s.IsNull() || s.IsUnknown() {
		return nil
	}
	v := s.ValueString()
	return &v
}

func bPtr(b types.Bool) *bool {
	if b.IsNull() || b.IsUnknown() {
		return nil
	}
	v := b.ValueBool()
	return &v
}

func iPtr(i types.Int64) *int64 {
	if i.IsNull() || i.IsUnknown() {
		return nil
	}
	v := i.ValueInt64()
	return &v
}

func strs(ctx context.Context, l types.List, diags *diag.Diagnostics) []string {
	if l.IsNull() || l.IsUnknown() {
		return nil
	}
	var out []string
	diags.Append(l.ElementsAs(ctx, &out, false)...)
	return out
}

// objs decodes a list of nested objects into T, skipping a null/unknown list.
func objs[T any](ctx context.Context, l types.List, diags *diag.Diagnostics) []T {
	if l.IsNull() || l.IsUnknown() {
		return nil
	}
	var out []T
	diags.Append(l.ElementsAs(ctx, &out, false)...)
	return out
}

// --- shared shapes --------------------------------------------------------

type actionPlan struct {
	Action types.String `tfsdk:"action"`
}

type actionBody struct {
	Action string `tfsdk:"action" json:"action"`
}

func actionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *actionBody {
	if !isKnown(o) {
		return nil
	}
	var p actionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &actionBody{Action: p.Action.ValueString()}
}

type excludedDomainsPlan struct {
	Action          types.String `tfsdk:"action"`
	ExcludedDomains types.List   `tfsdk:"excluded_domains"`
}

type excludedDomainsBody struct {
	Action          string   `tfsdk:"action" json:"action"`
	ExcludedDomains []string `tfsdk:"excluded_domains" json:"excludedDomains,omitempty"`
}

func excludedDomainsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *excludedDomainsBody {
	if !isKnown(o) {
		return nil
	}
	var p excludedDomainsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &excludedDomainsBody{
		Action:          p.Action.ValueString(),
		ExcludedDomains: strs(ctx, p.ExcludedDomains, diags),
	}
}

type includedDomainsPlan struct {
	Action          types.String `tfsdk:"action"`
	IncludedDomains types.List   `tfsdk:"included_domains"`
}

type includedDomainsBody struct {
	Action          string   `tfsdk:"action" json:"action"`
	IncludedDomains []string `tfsdk:"included_domains" json:"includedDomains,omitempty"`
}

func includedDomainsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *includedDomainsBody {
	if !isKnown(o) {
		return nil
	}
	var p includedDomainsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &includedDomainsBody{
		Action:          p.Action.ValueString(),
		IncludedDomains: strs(ctx, p.IncludedDomains, diags),
	}
}

// --- one-off shapes -------------------------------------------------------

type extensionRefPlan struct {
	Id types.String `tfsdk:"id"`
}

type extensionRefBody struct {
	Id string `tfsdk:"id" json:"id"`
}

type allowedOrBlockedExtensionsPlan struct {
	BlockUnknownRisk types.Bool   `tfsdk:"block_unknown_risk"`
	Extensions       types.List   `tfsdk:"extensions"`
	Mode             types.String `tfsdk:"mode"`
	RiskLevel        types.String `tfsdk:"risk_level"`
}

type allowedOrBlockedExtensionsBody struct {
	BlockUnknownRisk *bool              `tfsdk:"block_unknown_risk" json:"blockUnknownRisk,omitempty"`
	Extensions       []extensionRefBody `tfsdk:"extensions" json:"extensions,omitempty"`
	Mode             string             `tfsdk:"mode" json:"mode"`
	RiskLevel        *string            `tfsdk:"risk_level" json:"riskLevel,omitempty"`
}

func allowedOrBlockedExtensionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *allowedOrBlockedExtensionsBody {
	if !isKnown(o) {
		return nil
	}
	var p allowedOrBlockedExtensionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &allowedOrBlockedExtensionsBody{
		BlockUnknownRisk: bPtr(p.BlockUnknownRisk),
		Mode:             p.Mode.ValueString(),
		RiskLevel:        strPtr(p.RiskLevel),
	}
	for _, e := range objs[extensionRefPlan](ctx, p.Extensions, diags) {
		w.Extensions = append(w.Extensions, extensionRefBody{Id: e.Id.ValueString()})
	}
	return w
}

type allowedPrintersPlan struct {
	Action          types.String `tfsdk:"action"`
	AllowSaveAsPdf  types.Bool   `tfsdk:"allow_save_as_pdf"`
	AllowedPrinters types.List   `tfsdk:"allowed_printers"`
}

type allowedPrintersBody struct {
	Action          string   `tfsdk:"action" json:"action"`
	AllowSaveAsPdf  *bool    `tfsdk:"allow_save_as_pdf" json:"allowSaveAsPdf,omitempty"`
	AllowedPrinters []string `tfsdk:"allowed_printers" json:"allowedPrinters,omitempty"`
}

func allowedPrintersToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *allowedPrintersBody {
	if !isKnown(o) {
		return nil
	}
	var p allowedPrintersPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &allowedPrintersBody{
		Action:          p.Action.ValueString(),
		AllowSaveAsPdf:  bPtr(p.AllowSaveAsPdf),
		AllowedPrinters: strs(ctx, p.AllowedPrinters, diags),
	}
}

type identityProviderPlan struct {
	AuthProfileId         types.String `tfsdk:"auth_profile_id"`
	ForceReauthentication types.Bool   `tfsdk:"force_reauthentication"`
	Incognito             types.Bool   `tfsdk:"incognito"`
	ProfileSource         types.String `tfsdk:"profile_source"`
}

type identityProviderBody struct {
	AuthProfileId         *string `tfsdk:"auth_profile_id" json:"authProfileId,omitempty"`
	ForceReauthentication *bool   `tfsdk:"force_reauthentication" json:"forceReauthentication,omitempty"`
	Incognito             *bool   `tfsdk:"incognito" json:"incognito,omitempty"`
	ProfileSource         *string `tfsdk:"profile_source" json:"profileSource,omitempty"`
}

type passkeyPlan struct {
	ExternalAuthenticator types.Bool `tfsdk:"external_authenticator"`
	InternalAuthenticator types.Bool `tfsdk:"internal_authenticator"`
}

type passkeyBody struct {
	ExternalAuthenticator bool `tfsdk:"external_authenticator" json:"externalAuthenticator"`
	InternalAuthenticator bool `tfsdk:"internal_authenticator" json:"internalAuthenticator"`
}

type pinCodePlan struct {
	MaxFailedAttempts types.Int64 `tfsdk:"max_failed_attempts"`
	MinLength         types.Int64 `tfsdk:"min_length"`
}

type pinCodeBody struct {
	MaxFailedAttempts *int64 `tfsdk:"max_failed_attempts" json:"maxFailedAttempts,omitempty"`
	MinLength         *int64 `tfsdk:"min_length" json:"minLength,omitempty"`
}

type authenticationFactorPlan struct {
	IdentityProvider basetypes.ObjectValue `tfsdk:"identity_provider"`
	Method           types.String          `tfsdk:"method"`
	Passkey          basetypes.ObjectValue `tfsdk:"passkey"`
	PinCode          basetypes.ObjectValue `tfsdk:"pin_code"`
}

// authenticationFactorBody is the collapsed form of the spec's discriminated
// union (oneOf pinCode|passkey|identityProvider on "method"). Terraform has no sum
// type, so the schema carries the discriminator plus all three variants as
// optional; only the one matching method is populated in the request body.
type authenticationFactorBody struct {
	Method           string                `tfsdk:"method" json:"method"`
	IdentityProvider *identityProviderBody `tfsdk:"identity_provider" json:"identityProvider,omitempty"`
	Passkey          *passkeyBody          `tfsdk:"passkey" json:"passkey,omitempty"`
	PinCode          *pinCodeBody          `tfsdk:"pin_code" json:"pinCode,omitempty"`
}

func authenticationFactorToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *authenticationFactorBody {
	if !isKnown(o) {
		return nil
	}
	var p authenticationFactorPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &authenticationFactorBody{Method: p.Method.ValueString()}
	opts := basetypes.ObjectAsOptions{}

	if isKnown(p.IdentityProvider) {
		var v identityProviderPlan
		diags.Append(p.IdentityProvider.As(ctx, &v, opts)...)
		w.IdentityProvider = &identityProviderBody{
			AuthProfileId:         strPtr(v.AuthProfileId),
			ForceReauthentication: bPtr(v.ForceReauthentication),
			Incognito:             bPtr(v.Incognito),
			ProfileSource:         strPtr(v.ProfileSource),
		}
	}
	if isKnown(p.Passkey) {
		var v passkeyPlan
		diags.Append(p.Passkey.As(ctx, &v, opts)...)
		w.Passkey = &passkeyBody{
			ExternalAuthenticator: v.ExternalAuthenticator.ValueBool(),
			InternalAuthenticator: v.InternalAuthenticator.ValueBool(),
		}
	}
	if isKnown(p.PinCode) {
		var v pinCodePlan
		diags.Append(p.PinCode.As(ctx, &v, opts)...)
		w.PinCode = &pinCodeBody{
			MaxFailedAttempts: iPtr(v.MaxFailedAttempts),
			MinLength:         iPtr(v.MinLength),
		}
	}
	return w
}

type blockExtensionsByPermissionsPlan struct {
	Action             types.String `tfsdk:"action"`
	BlockedPermissions types.List   `tfsdk:"blocked_permissions"`
}

type blockExtensionsByPermissionsBody struct {
	Action             string   `tfsdk:"action" json:"action"`
	BlockedPermissions []string `tfsdk:"blocked_permissions" json:"blockedPermissions,omitempty"`
}

func blockExtensionsByPermissionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *blockExtensionsByPermissionsBody {
	if !isKnown(o) {
		return nil
	}
	var p blockExtensionsByPermissionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &blockExtensionsByPermissionsBody{
		Action:             p.Action.ValueString(),
		BlockedPermissions: strs(ctx, p.BlockedPermissions, diags),
	}
}

type browserLockPlan struct {
	Action             types.String `tfsdk:"action"`
	IdleTimeoutMinutes types.Int64  `tfsdk:"idle_timeout_minutes"`
}

type browserLockBody struct {
	Action             string `tfsdk:"action" json:"action"`
	IdleTimeoutMinutes *int64 `tfsdk:"idle_timeout_minutes" json:"idleTimeoutMinutes,omitempty"`
}

func browserLockToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *browserLockBody {
	if !isKnown(o) {
		return nil
	}
	var p browserLockPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &browserLockBody{
		Action:             p.Action.ValueString(),
		IdleTimeoutMinutes: iPtr(p.IdleTimeoutMinutes),
	}
}

type browserSelfProtectionPlan struct {
	Action      types.String `tfsdk:"action"`
	Enforcement types.String `tfsdk:"enforcement"`
}

type browserSelfProtectionBody struct {
	Action      string  `tfsdk:"action" json:"action"`
	Enforcement *string `tfsdk:"enforcement" json:"enforcement,omitempty"`
}

func browserSelfProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *browserSelfProtectionBody {
	if !isKnown(o) {
		return nil
	}
	var p browserSelfProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &browserSelfProtectionBody{
		Action:      p.Action.ValueString(),
		Enforcement: strPtr(p.Enforcement),
	}
}

type concurrentNumberOfDevicesPlan struct {
	Action            types.String `tfsdk:"action"`
	LimitMode         types.String `tfsdk:"limit_mode"`
	MaxDesktopDevices types.Int64  `tfsdk:"max_desktop_devices"`
	MaxMobileDevices  types.Int64  `tfsdk:"max_mobile_devices"`
	MaxTotalDevices   types.Int64  `tfsdk:"max_total_devices"`
}

type concurrentNumberOfDevicesBody struct {
	Action            string  `tfsdk:"action" json:"action"`
	LimitMode         *string `tfsdk:"limit_mode" json:"limitMode,omitempty"`
	MaxDesktopDevices *int64  `tfsdk:"max_desktop_devices" json:"maxDesktopDevices,omitempty"`
	MaxMobileDevices  *int64  `tfsdk:"max_mobile_devices" json:"maxMobileDevices,omitempty"`
	MaxTotalDevices   *int64  `tfsdk:"max_total_devices" json:"maxTotalDevices,omitempty"`
}

func concurrentNumberOfDevicesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *concurrentNumberOfDevicesBody {
	if !isKnown(o) {
		return nil
	}
	var p concurrentNumberOfDevicesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &concurrentNumberOfDevicesBody{
		Action:            p.Action.ValueString(),
		LimitMode:         strPtr(p.LimitMode),
		MaxDesktopDevices: iPtr(p.MaxDesktopDevices),
		MaxMobileDevices:  iPtr(p.MaxMobileDevices),
		MaxTotalDevices:   iPtr(p.MaxTotalDevices),
	}
}

type cookiesPlan struct {
	Action          types.String `tfsdk:"action"`
	ExcludedDomains types.List   `tfsdk:"excluded_domains"`
	IncludedDomains types.List   `tfsdk:"included_domains"`
}

type cookiesBody struct {
	Action          string   `tfsdk:"action" json:"action"`
	ExcludedDomains []string `tfsdk:"excluded_domains" json:"excludedDomains,omitempty"`
	IncludedDomains []string `tfsdk:"included_domains" json:"includedDomains,omitempty"`
}

func cookiesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *cookiesBody {
	if !isKnown(o) {
		return nil
	}
	var p cookiesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &cookiesBody{
		Action:          p.Action.ValueString(),
		ExcludedDomains: strs(ctx, p.ExcludedDomains, diags),
		IncludedDomains: strs(ctx, p.IncludedDomains, diags),
	}
}

type dnsOverHttpsPlan struct {
	Action      types.String `tfsdk:"action"`
	AdnsEnabled types.Bool   `tfsdk:"adns_enabled"`
	FailureMode types.String `tfsdk:"failure_mode"`
	ResolverUrl types.String `tfsdk:"resolver_url"`
}

type dnsOverHttpsBody struct {
	Action      string  `tfsdk:"action" json:"action"`
	AdnsEnabled *bool   `tfsdk:"adns_enabled" json:"adnsEnabled,omitempty"`
	FailureMode *string `tfsdk:"failure_mode" json:"failureMode,omitempty"`
	ResolverUrl *string `tfsdk:"resolver_url" json:"resolverUrl,omitempty"`
}

func dnsOverHttpsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *dnsOverHttpsBody {
	if !isKnown(o) {
		return nil
	}
	var p dnsOverHttpsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &dnsOverHttpsBody{
		Action:      p.Action.ValueString(),
		AdnsEnabled: bPtr(p.AdnsEnabled),
		FailureMode: strPtr(p.FailureMode),
		ResolverUrl: strPtr(p.ResolverUrl),
	}
}

type enhancedTrackingProtectionPlan struct {
	Action         types.String `tfsdk:"action"`
	ExcludeDomains types.List   `tfsdk:"exclude_domains"`
}

type enhancedTrackingProtectionBody struct {
	Action         string   `tfsdk:"action" json:"action"`
	ExcludeDomains []string `tfsdk:"exclude_domains" json:"excludeDomains,omitempty"`
}

func enhancedTrackingProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *enhancedTrackingProtectionBody {
	if !isKnown(o) {
		return nil
	}
	var p enhancedTrackingProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &enhancedTrackingProtectionBody{
		Action:         p.Action.ValueString(),
		ExcludeDomains: strs(ctx, p.ExcludeDomains, diags),
	}
}

type flushBrowserDataPlan struct {
	Action        types.String `tfsdk:"action"`
	DataTypes     types.List   `tfsdk:"data_types"`
	IntervalHours types.Int64  `tfsdk:"interval_hours"`
	Trigger       types.String `tfsdk:"trigger"`
}

type flushBrowserDataBody struct {
	Action        string   `tfsdk:"action" json:"action"`
	DataTypes     []string `tfsdk:"data_types" json:"dataTypes,omitempty"`
	IntervalHours *int64   `tfsdk:"interval_hours" json:"intervalHours,omitempty"`
	Trigger       *string  `tfsdk:"trigger" json:"trigger,omitempty"`
}

func flushBrowserDataToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *flushBrowserDataBody {
	if !isKnown(o) {
		return nil
	}
	var p flushBrowserDataPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &flushBrowserDataBody{
		Action:        p.Action.ValueString(),
		DataTypes:     strs(ctx, p.DataTypes, diags),
		IntervalHours: iPtr(p.IntervalHours),
		Trigger:       strPtr(p.Trigger),
	}
}

type forceHttpsPlan struct {
	Action          types.String `tfsdk:"action"`
	BlockBypass     types.Bool   `tfsdk:"block_bypass"`
	ExcludedDomains types.List   `tfsdk:"excluded_domains"`
}

type forceHttpsBody struct {
	Action          string   `tfsdk:"action" json:"action"`
	BlockBypass     *bool    `tfsdk:"block_bypass" json:"blockBypass,omitempty"`
	ExcludedDomains []string `tfsdk:"excluded_domains" json:"excludedDomains,omitempty"`
}

func forceHttpsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *forceHttpsBody {
	if !isKnown(o) {
		return nil
	}
	var p forceHttpsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &forceHttpsBody{
		Action:          p.Action.ValueString(),
		BlockBypass:     bPtr(p.BlockBypass),
		ExcludedDomains: strs(ctx, p.ExcludedDomains, diags),
	}
}

type ieSitePlan struct {
	DocumentMode types.String `tfsdk:"document_mode"`
	Url          types.String `tfsdk:"url"`
}

type ieSiteBody struct {
	DocumentMode *string `tfsdk:"document_mode" json:"documentMode,omitempty"`
	Url          string  `tfsdk:"url" json:"url"`
}

type internetExplorerCompatibilityModePlan struct {
	Sites types.List `tfsdk:"sites"`
}

type internetExplorerCompatibilityModeBody struct {
	Sites []ieSiteBody `tfsdk:"sites" json:"sites"`
}

func internetExplorerCompatibilityModeToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *internetExplorerCompatibilityModeBody {
	if !isKnown(o) {
		return nil
	}
	var p internetExplorerCompatibilityModePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &internetExplorerCompatibilityModeBody{}
	for _, s := range objs[ieSitePlan](ctx, p.Sites, diags) {
		w.Sites = append(w.Sites, ieSiteBody{
			DocumentMode: strPtr(s.DocumentMode),
			Url:          s.Url.ValueString(),
		})
	}
	return w
}

type keyloggingProtectionPlan struct {
	Action                types.String `tfsdk:"action"`
	PreventSimulatedInput types.Bool   `tfsdk:"prevent_simulated_input"`
}

type keyloggingProtectionBody struct {
	Action                string `tfsdk:"action" json:"action"`
	PreventSimulatedInput *bool  `tfsdk:"prevent_simulated_input" json:"preventSimulatedInput,omitempty"`
}

func keyloggingProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *keyloggingProtectionBody {
	if !isKnown(o) {
		return nil
	}
	var p keyloggingProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &keyloggingProtectionBody{
		Action:                p.Action.ValueString(),
		PreventSimulatedInput: bPtr(p.PreventSimulatedInput),
	}
}

type launchExceptionPlan struct {
	Action          types.String `tfsdk:"action"`
	Name            types.String `tfsdk:"name"`
	ProtocolSchemes types.List   `tfsdk:"protocol_schemes"`
}

type launchExceptionBody struct {
	Action          string   `tfsdk:"action" json:"action"`
	Name            string   `tfsdk:"name" json:"name"`
	ProtocolSchemes []string `tfsdk:"protocol_schemes" json:"protocolSchemes"`
}

type launchingExternalApplicationsPlan struct {
	Action     types.String `tfsdk:"action"`
	Exceptions types.List   `tfsdk:"exceptions"`
}

type launchingExternalApplicationsBody struct {
	Action     string                `tfsdk:"action" json:"action"`
	Exceptions []launchExceptionBody `tfsdk:"exceptions" json:"exceptions,omitempty"`
}

func launchingExternalApplicationsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *launchingExternalApplicationsBody {
	if !isKnown(o) {
		return nil
	}
	var p launchingExternalApplicationsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &launchingExternalApplicationsBody{Action: p.Action.ValueString()}
	for _, e := range objs[launchExceptionPlan](ctx, p.Exceptions, diags) {
		w.Exceptions = append(w.Exceptions, launchExceptionBody{
			Action:          e.Action.ValueString(),
			Name:            e.Name.ValueString(),
			ProtocolSchemes: strs(ctx, e.ProtocolSchemes, diags),
		})
	}
	return w
}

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
	Action                    string  `tfsdk:"action" json:"action"`
	DisablePasswordExport     *bool   `tfsdk:"disable_password_export" json:"disablePasswordExport,omitempty"`
	MfaPromptFrequencyMinutes *int64  `tfsdk:"mfa_prompt_frequency_minutes" json:"mfaPromptFrequencyMinutes,omitempty"`
	MfaRequired               *bool   `tfsdk:"mfa_required" json:"mfaRequired,omitempty"`
	UsePersonalStore          *bool   `tfsdk:"use_personal_store" json:"usePersonalStore,omitempty"`
	UseVaultStore             *bool   `tfsdk:"use_vault_store" json:"useVaultStore,omitempty"`
	VaultPermissions          *string `tfsdk:"vault_permissions" json:"vaultPermissions,omitempty"`
}

func legacyPasswordManagerToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *legacyPasswordManagerBody {
	if !isKnown(o) {
		return nil
	}
	var p legacyPasswordManagerPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &legacyPasswordManagerBody{
		Action:                    p.Action.ValueString(),
		DisablePasswordExport:     bPtr(p.DisablePasswordExport),
		MfaPromptFrequencyMinutes: iPtr(p.MfaPromptFrequencyMinutes),
		MfaRequired:               bPtr(p.MfaRequired),
		UsePersonalStore:          bPtr(p.UsePersonalStore),
		UseVaultStore:             bPtr(p.UseVaultStore),
		VaultPermissions:          strPtr(p.VaultPermissions),
	}
}

type localNetworkAccessRestrictionsPlan struct {
	Action    types.String `tfsdk:"action"`
	AllowList types.List   `tfsdk:"allow_list"`
	BlockList types.List   `tfsdk:"block_list"`
}

type localNetworkAccessRestrictionsBody struct {
	Action    string   `tfsdk:"action" json:"action"`
	AllowList []string `tfsdk:"allow_list" json:"allowList,omitempty"`
	BlockList []string `tfsdk:"block_list" json:"blockList,omitempty"`
}

func localNetworkAccessRestrictionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *localNetworkAccessRestrictionsBody {
	if !isKnown(o) {
		return nil
	}
	var p localNetworkAccessRestrictionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &localNetworkAccessRestrictionsBody{
		Action:    p.Action.ValueString(),
		AllowList: strs(ctx, p.AllowList, diags),
		BlockList: strs(ctx, p.BlockList, diags),
	}
}

type openLinksInExternalAppsPlan struct {
	Action      types.String `tfsdk:"action"`
	AllowedApps types.List   `tfsdk:"allowed_apps"`
}

type openLinksInExternalAppsBody struct {
	Action      string   `tfsdk:"action" json:"action"`
	AllowedApps []string `tfsdk:"allowed_apps" json:"allowedApps,omitempty"`
}

func openLinksInExternalAppsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *openLinksInExternalAppsBody {
	if !isKnown(o) {
		return nil
	}
	var p openLinksInExternalAppsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &openLinksInExternalAppsBody{
		Action:      p.Action.ValueString(),
		AllowedApps: strs(ctx, p.AllowedApps, diags),
	}
}

type passwordManagerPlan struct {
	Action                    types.String `tfsdk:"action"`
	MfaPromptFrequencyMinutes types.Int64  `tfsdk:"mfa_prompt_frequency_minutes"`
	MfaRequired               types.Bool   `tfsdk:"mfa_required"`
	SharingEnabled            types.Bool   `tfsdk:"sharing_enabled"`
}

type passwordManagerBody struct {
	Action                    string `tfsdk:"action" json:"action"`
	MfaPromptFrequencyMinutes *int64 `tfsdk:"mfa_prompt_frequency_minutes" json:"mfaPromptFrequencyMinutes,omitempty"`
	MfaRequired               *bool  `tfsdk:"mfa_required" json:"mfaRequired,omitempty"`
	SharingEnabled            *bool  `tfsdk:"sharing_enabled" json:"sharingEnabled,omitempty"`
}

func passwordManagerToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *passwordManagerBody {
	if !isKnown(o) {
		return nil
	}
	var p passwordManagerPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &passwordManagerBody{
		Action:                    p.Action.ValueString(),
		MfaPromptFrequencyMinutes: iPtr(p.MfaPromptFrequencyMinutes),
		MfaRequired:               bPtr(p.MfaRequired),
		SharingEnabled:            bPtr(p.SharingEnabled),
	}
}

type sessionRefreshPlan struct {
	Action             types.String `tfsdk:"action"`
	InactivityTimeout  types.String `tfsdk:"inactivity_timeout"`
	MaxSessionDuration types.String `tfsdk:"max_session_duration"`
	OnBrowserClosed    types.Bool   `tfsdk:"on_browser_closed"`
}

type sessionRefreshBody struct {
	Action             string  `tfsdk:"action" json:"action"`
	InactivityTimeout  *string `tfsdk:"inactivity_timeout" json:"inactivityTimeout,omitempty"`
	MaxSessionDuration *string `tfsdk:"max_session_duration" json:"maxSessionDuration,omitempty"`
	OnBrowserClosed    *bool   `tfsdk:"on_browser_closed" json:"onBrowserClosed,omitempty"`
}

func sessionRefreshToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *sessionRefreshBody {
	if !isKnown(o) {
		return nil
	}
	var p sessionRefreshPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &sessionRefreshBody{
		Action:             p.Action.ValueString(),
		InactivityTimeout:  strPtr(p.InactivityTimeout),
		MaxSessionDuration: strPtr(p.MaxSessionDuration),
		OnBrowserClosed:    bPtr(p.OnBrowserClosed),
	}
}

type certificatePlan struct {
	Content types.String `tfsdk:"content"`
	Name    types.String `tfsdk:"name"`
}

type certificateBody struct {
	Content string `tfsdk:"content" json:"content"`
	Name    string `tfsdk:"name" json:"name"`
}

type trustedCertificateAuthoritiesPlan struct {
	AdditionalCertificates types.List   `tfsdk:"additional_certificates"`
	Mode                   types.String `tfsdk:"mode"`
}

type trustedCertificateAuthoritiesBody struct {
	AdditionalCertificates []certificateBody `tfsdk:"additional_certificates" json:"additionalCertificates,omitempty"`
	Mode                   *string           `tfsdk:"mode" json:"mode,omitempty"`
}

func trustedCertificateAuthoritiesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *trustedCertificateAuthoritiesBody {
	if !isKnown(o) {
		return nil
	}
	var p trustedCertificateAuthoritiesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &trustedCertificateAuthoritiesBody{Mode: strPtr(p.Mode)}
	for _, c := range objs[certificatePlan](ctx, p.AdditionalCertificates, diags) {
		w.AdditionalCertificates = append(w.AdditionalCertificates, certificateBody{
			Content: c.Content.ValueString(),
			Name:    c.Name.ValueString(),
		})
	}
	return w
}

// --- the controls payload -------------------------------------------------

// controlsBody is the `controls` object. Every field is omitempty: the API takes
// only the controls actually configured, and requires at least one
// (minProperties: 1).
type controlsBody struct {
	AdvancedBrowserProtection         *actionBody                            `tfsdk:"advanced_browser_protection" json:"advancedBrowserProtection,omitempty"`
	AllowedOrBlockedExtensions        *allowedOrBlockedExtensionsBody        `tfsdk:"allowed_or_blocked_extensions" json:"allowedOrBlockedExtensions,omitempty"`
	AllowedPrinters                   *allowedPrintersBody                   `tfsdk:"allowed_printers" json:"allowedPrinters,omitempty"`
	AuthenticationFactor              *authenticationFactorBody              `tfsdk:"authentication_factor" json:"authenticationFactor,omitempty"`
	AuthenticationServerAllowlist     *includedDomainsBody                   `tfsdk:"authentication_server_allowlist" json:"authenticationServerAllowlist,omitempty"`
	AutofillOfCreditCards             *actionBody                            `tfsdk:"autofill_of_credit_cards" json:"autofillOfCreditCards,omitempty"`
	AutofillOfForms                   *actionBody                            `tfsdk:"autofill_of_forms" json:"autofillOfForms,omitempty"`
	BasicAuthenticationOverHttp       *actionBody                            `tfsdk:"basic_authentication_over_http" json:"basicAuthenticationOverHttp,omitempty"`
	BlockExtensionsByPermissions      *blockExtensionsByPermissionsBody      `tfsdk:"block_extensions_by_permissions" json:"blockExtensionsByPermissions,omitempty"`
	BrowserHistory                    *actionBody                            `tfsdk:"browser_history" json:"browserHistory,omitempty"`
	BrowserLock                       *browserLockBody                       `tfsdk:"browser_lock" json:"browserLock,omitempty"`
	BrowserSelfProtection             *browserSelfProtectionBody             `tfsdk:"browser_self_protection" json:"browserSelfProtection,omitempty"`
	Cast                              *actionBody                            `tfsdk:"cast" json:"cast,omitempty"`
	ConcurrentNumberOfDevices         *concurrentNumberOfDevicesBody         `tfsdk:"concurrent_number_of_devices" json:"concurrentNumberOfDevices,omitempty"`
	Cookies                           *cookiesBody                           `tfsdk:"cookies" json:"cookies,omitempty"`
	CookiesProtection                 *actionBody                            `tfsdk:"cookies_protection" json:"cookiesProtection,omitempty"`
	DeveloperToolsForExtensions       *actionBody                            `tfsdk:"developer_tools_for_extensions" json:"developerToolsForExtensions,omitempty"`
	DnsOverHttps                      *dnsOverHttpsBody                      `tfsdk:"dns_over_https" json:"dnsOverHttps,omitempty"`
	EndProcessViaTaskManager          *actionBody                            `tfsdk:"end_process_via_task_manager" json:"endProcessViaTaskManager,omitempty"`
	EnhancedTrackingProtection        *enhancedTrackingProtectionBody        `tfsdk:"enhanced_tracking_protection" json:"enhancedTrackingProtection,omitempty"`
	FileSystemApi                     *actionBody                            `tfsdk:"file_system_api" json:"fileSystemApi,omitempty"`
	FlushBrowserData                  *flushBrowserDataBody                  `tfsdk:"flush_browser_data" json:"flushBrowserData,omitempty"`
	ForceHttps                        *forceHttpsBody                        `tfsdk:"force_https" json:"forceHttps,omitempty"`
	GoogleCloudPrint                  *actionBody                            `tfsdk:"google_cloud_print" json:"googleCloudPrint,omitempty"`
	HardwareBackedKeysProtection      *actionBody                            `tfsdk:"hardware_backed_keys_protection" json:"hardwareBackedKeysProtection,omitempty"`
	HideSensitiveDataFromExtensions   *actionBody                            `tfsdk:"hide_sensitive_data_from_extensions" json:"hideSensitiveDataFromExtensions,omitempty"`
	InternetExplorerCompatibilityMode *internetExplorerCompatibilityModeBody `tfsdk:"internet_explorer_compatibility_mode" json:"internetExplorerCompatibilityMode,omitempty"`
	JavaScriptRunningFromOmnibox      *actionBody                            `tfsdk:"java_script_running_from_omnibox" json:"javaScriptRunningFromOmnibox,omitempty"`
	JavaScriptV8JitAndWebAssembly     *excludedDomainsBody                   `tfsdk:"java_script_v8jit_and_web_assembly" json:"javaScriptV8JitAndWebAssembly,omitempty"`
	KerberosDelegationAllowlist       *includedDomainsBody                   `tfsdk:"kerberos_delegation_allowlist" json:"kerberosDelegationAllowlist,omitempty"`
	KeyloggingProtection              *keyloggingProtectionBody              `tfsdk:"keylogging_protection" json:"keyloggingProtection,omitempty"`
	LaunchingExternalApplications     *launchingExternalApplicationsBody     `tfsdk:"launching_external_applications" json:"launchingExternalApplications,omitempty"`
	LegacyPasswordManager             *legacyPasswordManagerBody             `tfsdk:"legacy_password_manager" json:"legacyPasswordManager,omitempty"`
	LocalFonts                        *actionBody                            `tfsdk:"local_fonts" json:"localFonts,omitempty"`
	LocalNetworkAccessRestrictions    *localNetworkAccessRestrictionsBody    `tfsdk:"local_network_access_restrictions" json:"localNetworkAccessRestrictions,omitempty"`
	MobilePasswordSaving              *actionBody                            `tfsdk:"mobile_password_saving" json:"mobilePasswordSaving,omitempty"`
	NativeMessagingHosts              *actionBody                            `tfsdk:"native_messaging_hosts" json:"nativeMessagingHosts,omitempty"`
	Notifications                     *excludedDomainsBody                   `tfsdk:"notifications" json:"notifications,omitempty"`
	OpenLinksInExternalApps           *openLinksInExternalAppsBody           `tfsdk:"open_links_in_external_apps" json:"openLinksInExternalApps,omitempty"`
	PagesWithInsecureContent          *excludedDomainsBody                   `tfsdk:"pages_with_insecure_content" json:"pagesWithInsecureContent,omitempty"`
	PagesWithSslErrors                *actionBody                            `tfsdk:"pages_with_ssl_errors" json:"pagesWithSslErrors,omitempty"`
	PasswordManager                   *passwordManagerBody                   `tfsdk:"password_manager" json:"passwordManager,omitempty"`
	Pdfium                            *actionBody                            `tfsdk:"pdfium" json:"pdfium,omitempty"`
	Popups                            *excludedDomainsBody                   `tfsdk:"popups" json:"popups,omitempty"`
	PostQuantumKeySecurity            *actionBody                            `tfsdk:"post_quantum_key_security" json:"postQuantumKeySecurity,omitempty"`
	PrintPreview                      *actionBody                            `tfsdk:"print_preview" json:"printPreview,omitempty"`
	QuicProtocol                      *actionBody                            `tfsdk:"quic_protocol" json:"quicProtocol,omitempty"`
	RemoteDebugging                   *actionBody                            `tfsdk:"remote_debugging" json:"remoteDebugging,omitempty"`
	RemoteHostFirewallTraversal       *actionBody                            `tfsdk:"remote_host_firewall_traversal" json:"remoteHostFirewallTraversal,omitempty"`
	RestrictExtensionHostPermissions  *includedDomainsBody                   `tfsdk:"restrict_extension_host_permissions" json:"restrictExtensionHostPermissions,omitempty"`
	SensorsApi                        *actionBody                            `tfsdk:"sensors_api" json:"sensorsApi,omitempty"`
	SessionRefresh                    *sessionRefreshBody                    `tfsdk:"session_refresh" json:"sessionRefresh,omitempty"`
	StrictOriginIsolation             *actionBody                            `tfsdk:"strict_origin_isolation" json:"strictOriginIsolation,omitempty"`
	ThirdPartyCookies                 *actionBody                            `tfsdk:"third_party_cookies" json:"thirdPartyCookies,omitempty"`
	TrustedCertificateAuthorities     *trustedCertificateAuthoritiesBody     `tfsdk:"trusted_certificate_authorities" json:"trustedCertificateAuthorities,omitempty"`
	UserDataDirectoryProtection       *actionBody                            `tfsdk:"user_data_directory_protection" json:"userDataDirectoryProtection,omitempty"`
	WebBluetoothApi                   *actionBody                            `tfsdk:"web_bluetooth_api" json:"webBluetoothApi,omitempty"`
	WebClipboardApi                   *actionBody                            `tfsdk:"web_clipboard_api" json:"webClipboardApi,omitempty"`
	WebGlApi                          *actionBody                            `tfsdk:"web_gl_api" json:"webGlApi,omitempty"`
	WebHidApi                         *actionBody                            `tfsdk:"web_hid_api" json:"webHidApi,omitempty"`
	WebRtc                            *excludedDomainsBody                   `tfsdk:"web_rtc" json:"webRtc,omitempty"`
	WebSerialApi                      *actionBody                            `tfsdk:"web_serial_api" json:"webSerialApi,omitempty"`
	WebUsbApi                         *actionBody                            `tfsdk:"web_usb_api" json:"webUsbApi,omitempty"`
}

// controlsToBody translates the planned controls object into the payload.
// Returns nil when no control is set, which the caller reports as an error —
// the API requires at least one.
func controlsToBody(ctx context.Context, c gen.ControlsValue, diags *diag.Diagnostics) *controlsBody {
	if c.IsNull() || c.IsUnknown() {
		return nil
	}
	return &controlsBody{
		AdvancedBrowserProtection:         actionToBody(ctx, c.AdvancedBrowserProtection, diags),
		AllowedOrBlockedExtensions:        allowedOrBlockedExtensionsToBody(ctx, c.AllowedOrBlockedExtensions, diags),
		AllowedPrinters:                   allowedPrintersToBody(ctx, c.AllowedPrinters, diags),
		AuthenticationFactor:              authenticationFactorToBody(ctx, c.AuthenticationFactor, diags),
		AuthenticationServerAllowlist:     includedDomainsToBody(ctx, c.AuthenticationServerAllowlist, diags),
		AutofillOfCreditCards:             actionToBody(ctx, c.AutofillOfCreditCards, diags),
		AutofillOfForms:                   actionToBody(ctx, c.AutofillOfForms, diags),
		BasicAuthenticationOverHttp:       actionToBody(ctx, c.BasicAuthenticationOverHttp, diags),
		BlockExtensionsByPermissions:      blockExtensionsByPermissionsToBody(ctx, c.BlockExtensionsByPermissions, diags),
		BrowserHistory:                    actionToBody(ctx, c.BrowserHistory, diags),
		BrowserLock:                       browserLockToBody(ctx, c.BrowserLock, diags),
		BrowserSelfProtection:             browserSelfProtectionToBody(ctx, c.BrowserSelfProtection, diags),
		Cast:                              actionToBody(ctx, c.Cast, diags),
		ConcurrentNumberOfDevices:         concurrentNumberOfDevicesToBody(ctx, c.ConcurrentNumberOfDevices, diags),
		Cookies:                           cookiesToBody(ctx, c.Cookies, diags),
		CookiesProtection:                 actionToBody(ctx, c.CookiesProtection, diags),
		DeveloperToolsForExtensions:       actionToBody(ctx, c.DeveloperToolsForExtensions, diags),
		DnsOverHttps:                      dnsOverHttpsToBody(ctx, c.DnsOverHttps, diags),
		EndProcessViaTaskManager:          actionToBody(ctx, c.EndProcessViaTaskManager, diags),
		EnhancedTrackingProtection:        enhancedTrackingProtectionToBody(ctx, c.EnhancedTrackingProtection, diags),
		FileSystemApi:                     actionToBody(ctx, c.FileSystemApi, diags),
		FlushBrowserData:                  flushBrowserDataToBody(ctx, c.FlushBrowserData, diags),
		ForceHttps:                        forceHttpsToBody(ctx, c.ForceHttps, diags),
		GoogleCloudPrint:                  actionToBody(ctx, c.GoogleCloudPrint, diags),
		HardwareBackedKeysProtection:      actionToBody(ctx, c.HardwareBackedKeysProtection, diags),
		HideSensitiveDataFromExtensions:   actionToBody(ctx, c.HideSensitiveDataFromExtensions, diags),
		InternetExplorerCompatibilityMode: internetExplorerCompatibilityModeToBody(ctx, c.InternetExplorerCompatibilityMode, diags),
		JavaScriptRunningFromOmnibox:      actionToBody(ctx, c.JavaScriptRunningFromOmnibox, diags),
		JavaScriptV8JitAndWebAssembly:     excludedDomainsToBody(ctx, c.JavaScriptV8jitAndWebAssembly, diags),
		KerberosDelegationAllowlist:       includedDomainsToBody(ctx, c.KerberosDelegationAllowlist, diags),
		KeyloggingProtection:              keyloggingProtectionToBody(ctx, c.KeyloggingProtection, diags),
		LaunchingExternalApplications:     launchingExternalApplicationsToBody(ctx, c.LaunchingExternalApplications, diags),
		LegacyPasswordManager:             legacyPasswordManagerToBody(ctx, c.LegacyPasswordManager, diags),
		LocalFonts:                        actionToBody(ctx, c.LocalFonts, diags),
		LocalNetworkAccessRestrictions:    localNetworkAccessRestrictionsToBody(ctx, c.LocalNetworkAccessRestrictions, diags),
		MobilePasswordSaving:              actionToBody(ctx, c.MobilePasswordSaving, diags),
		NativeMessagingHosts:              actionToBody(ctx, c.NativeMessagingHosts, diags),
		Notifications:                     excludedDomainsToBody(ctx, c.Notifications, diags),
		OpenLinksInExternalApps:           openLinksInExternalAppsToBody(ctx, c.OpenLinksInExternalApps, diags),
		PagesWithInsecureContent:          excludedDomainsToBody(ctx, c.PagesWithInsecureContent, diags),
		PagesWithSslErrors:                actionToBody(ctx, c.PagesWithSslErrors, diags),
		PasswordManager:                   passwordManagerToBody(ctx, c.PasswordManager, diags),
		Pdfium:                            actionToBody(ctx, c.Pdfium, diags),
		Popups:                            excludedDomainsToBody(ctx, c.Popups, diags),
		PostQuantumKeySecurity:            actionToBody(ctx, c.PostQuantumKeySecurity, diags),
		PrintPreview:                      actionToBody(ctx, c.PrintPreview, diags),
		QuicProtocol:                      actionToBody(ctx, c.QuicProtocol, diags),
		RemoteDebugging:                   actionToBody(ctx, c.RemoteDebugging, diags),
		RemoteHostFirewallTraversal:       actionToBody(ctx, c.RemoteHostFirewallTraversal, diags),
		RestrictExtensionHostPermissions:  includedDomainsToBody(ctx, c.RestrictExtensionHostPermissions, diags),
		SensorsApi:                        actionToBody(ctx, c.SensorsApi, diags),
		SessionRefresh:                    sessionRefreshToBody(ctx, c.SessionRefresh, diags),
		StrictOriginIsolation:             actionToBody(ctx, c.StrictOriginIsolation, diags),
		ThirdPartyCookies:                 actionToBody(ctx, c.ThirdPartyCookies, diags),
		TrustedCertificateAuthorities:     trustedCertificateAuthoritiesToBody(ctx, c.TrustedCertificateAuthorities, diags),
		UserDataDirectoryProtection:       actionToBody(ctx, c.UserDataDirectoryProtection, diags),
		WebBluetoothApi:                   actionToBody(ctx, c.WebBluetoothApi, diags),
		WebClipboardApi:                   actionToBody(ctx, c.WebClipboardApi, diags),
		WebGlApi:                          actionToBody(ctx, c.WebGlApi, diags),
		WebHidApi:                         actionToBody(ctx, c.WebHidApi, diags),
		WebRtc:                            excludedDomainsToBody(ctx, c.WebRtc, diags),
		WebSerialApi:                      actionToBody(ctx, c.WebSerialApi, diags),
		WebUsbApi:                         actionToBody(ctx, c.WebUsbApi, diags),
	}
}

// --- read side ------------------------------------------------------------

// controlObject builds one control's state object from its decoded API form, or a
// typed null when the response omitted that control. Leaving it unset is not an
// option: every control is Optional+Computed, so an unconfigured one is unknown in
// the plan and must resolve to a known value by the end of apply.
func controlObject[T any](ctx context.Context, t attr.Type, v *T, diags *diag.Diagnostics) basetypes.ObjectValue {
	ot, ok := t.(basetypes.ObjectType)
	if !ok {
		diags.AddError("Error reading Security Rule", "control attribute is not an object type")
		return basetypes.NewObjectNull(nil)
	}
	if v == nil {
		return types.ObjectNull(ot.AttrTypes)
	}
	o, d := types.ObjectValueFrom(ctx, ot.AttrTypes, v)
	diags.Append(d...)
	return o
}

// controlsToState is the mirror of controlsToBody: it turns the decoded GET
// response into resource state. The GET returns the same SecurityControls object
// the write side sends, so the *Wire structs describe both directions; their tfsdk
// tags drive the mapping back into the schema's types.
func controlsToState(ctx context.Context, w *controlsBody, diags *diag.Diagnostics) gen.ControlsValue {
	if w == nil {
		return gen.NewControlsValueNull()
	}
	at := gen.ControlsValue{}.AttributeTypes(ctx)
	v, d := gen.NewControlsValue(at, map[string]attr.Value{
		"advanced_browser_protection":          controlObject(ctx, at["advanced_browser_protection"], w.AdvancedBrowserProtection, diags),
		"allowed_or_blocked_extensions":        controlObject(ctx, at["allowed_or_blocked_extensions"], w.AllowedOrBlockedExtensions, diags),
		"allowed_printers":                     controlObject(ctx, at["allowed_printers"], w.AllowedPrinters, diags),
		"authentication_factor":                controlObject(ctx, at["authentication_factor"], w.AuthenticationFactor, diags),
		"authentication_server_allowlist":      controlObject(ctx, at["authentication_server_allowlist"], w.AuthenticationServerAllowlist, diags),
		"autofill_of_credit_cards":             controlObject(ctx, at["autofill_of_credit_cards"], w.AutofillOfCreditCards, diags),
		"autofill_of_forms":                    controlObject(ctx, at["autofill_of_forms"], w.AutofillOfForms, diags),
		"basic_authentication_over_http":       controlObject(ctx, at["basic_authentication_over_http"], w.BasicAuthenticationOverHttp, diags),
		"block_extensions_by_permissions":      controlObject(ctx, at["block_extensions_by_permissions"], w.BlockExtensionsByPermissions, diags),
		"browser_history":                      controlObject(ctx, at["browser_history"], w.BrowserHistory, diags),
		"browser_lock":                         controlObject(ctx, at["browser_lock"], w.BrowserLock, diags),
		"browser_self_protection":              controlObject(ctx, at["browser_self_protection"], w.BrowserSelfProtection, diags),
		"cast":                                 controlObject(ctx, at["cast"], w.Cast, diags),
		"concurrent_number_of_devices":         controlObject(ctx, at["concurrent_number_of_devices"], w.ConcurrentNumberOfDevices, diags),
		"cookies":                              controlObject(ctx, at["cookies"], w.Cookies, diags),
		"cookies_protection":                   controlObject(ctx, at["cookies_protection"], w.CookiesProtection, diags),
		"developer_tools_for_extensions":       controlObject(ctx, at["developer_tools_for_extensions"], w.DeveloperToolsForExtensions, diags),
		"dns_over_https":                       controlObject(ctx, at["dns_over_https"], w.DnsOverHttps, diags),
		"end_process_via_task_manager":         controlObject(ctx, at["end_process_via_task_manager"], w.EndProcessViaTaskManager, diags),
		"enhanced_tracking_protection":         controlObject(ctx, at["enhanced_tracking_protection"], w.EnhancedTrackingProtection, diags),
		"file_system_api":                      controlObject(ctx, at["file_system_api"], w.FileSystemApi, diags),
		"flush_browser_data":                   controlObject(ctx, at["flush_browser_data"], w.FlushBrowserData, diags),
		"force_https":                          controlObject(ctx, at["force_https"], w.ForceHttps, diags),
		"google_cloud_print":                   controlObject(ctx, at["google_cloud_print"], w.GoogleCloudPrint, diags),
		"hardware_backed_keys_protection":      controlObject(ctx, at["hardware_backed_keys_protection"], w.HardwareBackedKeysProtection, diags),
		"hide_sensitive_data_from_extensions":  controlObject(ctx, at["hide_sensitive_data_from_extensions"], w.HideSensitiveDataFromExtensions, diags),
		"internet_explorer_compatibility_mode": controlObject(ctx, at["internet_explorer_compatibility_mode"], w.InternetExplorerCompatibilityMode, diags),
		"java_script_running_from_omnibox":     controlObject(ctx, at["java_script_running_from_omnibox"], w.JavaScriptRunningFromOmnibox, diags),
		"java_script_v8jit_and_web_assembly":   controlObject(ctx, at["java_script_v8jit_and_web_assembly"], w.JavaScriptV8JitAndWebAssembly, diags),
		"kerberos_delegation_allowlist":        controlObject(ctx, at["kerberos_delegation_allowlist"], w.KerberosDelegationAllowlist, diags),
		"keylogging_protection":                controlObject(ctx, at["keylogging_protection"], w.KeyloggingProtection, diags),
		"launching_external_applications":      controlObject(ctx, at["launching_external_applications"], w.LaunchingExternalApplications, diags),
		"legacy_password_manager":              controlObject(ctx, at["legacy_password_manager"], w.LegacyPasswordManager, diags),
		"local_fonts":                          controlObject(ctx, at["local_fonts"], w.LocalFonts, diags),
		"local_network_access_restrictions":    controlObject(ctx, at["local_network_access_restrictions"], w.LocalNetworkAccessRestrictions, diags),
		"mobile_password_saving":               controlObject(ctx, at["mobile_password_saving"], w.MobilePasswordSaving, diags),
		"native_messaging_hosts":               controlObject(ctx, at["native_messaging_hosts"], w.NativeMessagingHosts, diags),
		"notifications":                        controlObject(ctx, at["notifications"], w.Notifications, diags),
		"open_links_in_external_apps":          controlObject(ctx, at["open_links_in_external_apps"], w.OpenLinksInExternalApps, diags),
		"pages_with_insecure_content":          controlObject(ctx, at["pages_with_insecure_content"], w.PagesWithInsecureContent, diags),
		"pages_with_ssl_errors":                controlObject(ctx, at["pages_with_ssl_errors"], w.PagesWithSslErrors, diags),
		"password_manager":                     controlObject(ctx, at["password_manager"], w.PasswordManager, diags),
		"pdfium":                               controlObject(ctx, at["pdfium"], w.Pdfium, diags),
		"popups":                               controlObject(ctx, at["popups"], w.Popups, diags),
		"post_quantum_key_security":            controlObject(ctx, at["post_quantum_key_security"], w.PostQuantumKeySecurity, diags),
		"print_preview":                        controlObject(ctx, at["print_preview"], w.PrintPreview, diags),
		"quic_protocol":                        controlObject(ctx, at["quic_protocol"], w.QuicProtocol, diags),
		"remote_debugging":                     controlObject(ctx, at["remote_debugging"], w.RemoteDebugging, diags),
		"remote_host_firewall_traversal":       controlObject(ctx, at["remote_host_firewall_traversal"], w.RemoteHostFirewallTraversal, diags),
		"restrict_extension_host_permissions":  controlObject(ctx, at["restrict_extension_host_permissions"], w.RestrictExtensionHostPermissions, diags),
		"sensors_api":                          controlObject(ctx, at["sensors_api"], w.SensorsApi, diags),
		"session_refresh":                      controlObject(ctx, at["session_refresh"], w.SessionRefresh, diags),
		"strict_origin_isolation":              controlObject(ctx, at["strict_origin_isolation"], w.StrictOriginIsolation, diags),
		"third_party_cookies":                  controlObject(ctx, at["third_party_cookies"], w.ThirdPartyCookies, diags),
		"trusted_certificate_authorities":      controlObject(ctx, at["trusted_certificate_authorities"], w.TrustedCertificateAuthorities, diags),
		"user_data_directory_protection":       controlObject(ctx, at["user_data_directory_protection"], w.UserDataDirectoryProtection, diags),
		"web_bluetooth_api":                    controlObject(ctx, at["web_bluetooth_api"], w.WebBluetoothApi, diags),
		"web_clipboard_api":                    controlObject(ctx, at["web_clipboard_api"], w.WebClipboardApi, diags),
		"web_gl_api":                           controlObject(ctx, at["web_gl_api"], w.WebGlApi, diags),
		"web_hid_api":                          controlObject(ctx, at["web_hid_api"], w.WebHidApi, diags),
		"web_rtc":                              controlObject(ctx, at["web_rtc"], w.WebRtc, diags),
		"web_serial_api":                       controlObject(ctx, at["web_serial_api"], w.WebSerialApi, diags),
		"web_usb_api":                          controlObject(ctx, at["web_usb_api"], w.WebUsbApi, diags),
	})
	diags.Append(d...)
	return v
}

// mergeControls overlays the API response onto what we sent, key by key.
//
// The API accepts fields it does not echo back: send
// allowedPrinters.allowSaveAsPdf=true and the GET returns only {action}. Building
// state from the response alone would null that field, and because it carries a
// schema default the plan had it known — so Terraform rejects the apply with
// "provider produced inconsistent result".
//
// The rule is the same one Read applies elsewhere: a field the response omits
// keeps the value we already had. Merging the two JSON encodings applies it at
// every depth without a bespoke merge per control shape; sent is the plan on
// create/update and prior state on read.
func mergeControls(sent, got *controlsBody, diags *diag.Diagnostics) *controlsBody {
	if sent == nil {
		return got
	}
	if got == nil {
		return sent
	}

	toMap := func(v *controlsBody) map[string]any {
		raw, err := json.Marshal(v)
		if err != nil {
			diags.AddError("Error reading Security Rule", "encoding controls: "+err.Error())
			return nil
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			diags.AddError("Error reading Security Rule", "decoding controls: "+err.Error())
			return nil
		}
		return m
	}

	base, over := toMap(sent), toMap(got)
	if diags.HasError() {
		return got
	}

	raw, err := json.Marshal(overlay(base, over))
	if err != nil {
		diags.AddError("Error reading Security Rule", "re-encoding controls: "+err.Error())
		return got
	}
	var out controlsBody
	if err := json.Unmarshal(raw, &out); err != nil {
		diags.AddError("Error reading Security Rule", "re-decoding controls: "+err.Error())
		return got
	}
	return &out
}

// overlay merges over onto base, recursing into nested objects. Lists are taken
// wholesale from over — a list the API returns is authoritative, since a partial
// element-wise merge would be meaningless.
func overlay(base, over map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		if bm, ok := out[k].(map[string]any); ok {
			if om, ok := v.(map[string]any); ok {
				out[k] = overlay(bm, om)
				continue
			}
		}
		out[k] = v
	}
	return out
}
