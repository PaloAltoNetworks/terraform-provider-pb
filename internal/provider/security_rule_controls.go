// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
)

// The controls tree is translated with two types per shape: a *plan* struct of
// framework types (which can hold unknown) that the planned object decodes into,
// and a *wire* struct of plain Go types carrying the json tags actually sent.
// One struct cannot do both — an Optional+Computed attribute the practitioner did
// not configure is unknown in the plan, and unknown does not fit a string or
// []string.
//
// 42 of the 63 controls share three shapes ({action}, {action, excludedDomains},
// {action, includedDomains}); the remaining 21 are one-offs.
//
// Wire names are written out rather than derived. Deriving them by re-camelising
// the schema name is wrong for javaScriptV8JitAndWebAssembly, and across the wider
// spec for macOS, SIP, profilePictureURL and others — a silently ignored key, not
// an error.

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

type actionWire struct {
	Action string `json:"action"`
}

func actionToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *actionWire {
	if !isKnown(o) {
		return nil
	}
	var p actionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &actionWire{Action: p.Action.ValueString()}
}

type excludedDomainsPlan struct {
	Action          types.String `tfsdk:"action"`
	ExcludedDomains types.List   `tfsdk:"excluded_domains"`
}

type excludedDomainsWire struct {
	Action          string   `json:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty"`
}

func excludedDomainsToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *excludedDomainsWire {
	if !isKnown(o) {
		return nil
	}
	var p excludedDomainsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &excludedDomainsWire{
		Action:          p.Action.ValueString(),
		ExcludedDomains: strs(ctx, p.ExcludedDomains, diags),
	}
}

type includedDomainsPlan struct {
	Action          types.String `tfsdk:"action"`
	IncludedDomains types.List   `tfsdk:"included_domains"`
}

type includedDomainsWire struct {
	Action          string   `json:"action"`
	IncludedDomains []string `json:"includedDomains,omitempty"`
}

func includedDomainsToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *includedDomainsWire {
	if !isKnown(o) {
		return nil
	}
	var p includedDomainsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &includedDomainsWire{
		Action:          p.Action.ValueString(),
		IncludedDomains: strs(ctx, p.IncludedDomains, diags),
	}
}

// --- one-off shapes -------------------------------------------------------

type extensionRefPlan struct {
	Id types.String `tfsdk:"id"`
}

type extensionRefWire struct {
	Id string `json:"id"`
}

type allowedOrBlockedExtensionsPlan struct {
	BlockUnknownRisk types.Bool   `tfsdk:"block_unknown_risk"`
	Extensions       types.List   `tfsdk:"extensions"`
	Mode             types.String `tfsdk:"mode"`
	RiskLevel        types.String `tfsdk:"risk_level"`
}

type allowedOrBlockedExtensionsWire struct {
	BlockUnknownRisk *bool              `json:"blockUnknownRisk,omitempty"`
	Extensions       []extensionRefWire `json:"extensions,omitempty"`
	Mode             string             `json:"mode"`
	RiskLevel        *string            `json:"riskLevel,omitempty"`
}

func allowedOrBlockedExtensionsToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *allowedOrBlockedExtensionsWire {
	if !isKnown(o) {
		return nil
	}
	var p allowedOrBlockedExtensionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &allowedOrBlockedExtensionsWire{
		BlockUnknownRisk: bPtr(p.BlockUnknownRisk),
		Mode:             p.Mode.ValueString(),
		RiskLevel:        strPtr(p.RiskLevel),
	}
	for _, e := range objs[extensionRefPlan](ctx, p.Extensions, diags) {
		w.Extensions = append(w.Extensions, extensionRefWire{Id: e.Id.ValueString()})
	}
	return w
}

type allowedPrintersPlan struct {
	Action          types.String `tfsdk:"action"`
	AllowSaveAsPdf  types.Bool   `tfsdk:"allow_save_as_pdf"`
	AllowedPrinters types.List   `tfsdk:"allowed_printers"`
}

type allowedPrintersWire struct {
	Action          string   `json:"action"`
	AllowSaveAsPdf  *bool    `json:"allowSaveAsPdf,omitempty"`
	AllowedPrinters []string `json:"allowedPrinters,omitempty"`
}

func allowedPrintersToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *allowedPrintersWire {
	if !isKnown(o) {
		return nil
	}
	var p allowedPrintersPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &allowedPrintersWire{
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

type identityProviderWire struct {
	AuthProfileId         *string `json:"authProfileId,omitempty"`
	ForceReauthentication *bool   `json:"forceReauthentication,omitempty"`
	Incognito             *bool   `json:"incognito,omitempty"`
	ProfileSource         *string `json:"profileSource,omitempty"`
}

type passkeyPlan struct {
	ExternalAuthenticator types.Bool `tfsdk:"external_authenticator"`
	InternalAuthenticator types.Bool `tfsdk:"internal_authenticator"`
}

type passkeyWire struct {
	ExternalAuthenticator bool `json:"externalAuthenticator"`
	InternalAuthenticator bool `json:"internalAuthenticator"`
}

type pinCodePlan struct {
	MaxFailedAttempts types.Int64 `tfsdk:"max_failed_attempts"`
	MinLength         types.Int64 `tfsdk:"min_length"`
}

type pinCodeWire struct {
	MaxFailedAttempts *int64 `json:"maxFailedAttempts,omitempty"`
	MinLength         *int64 `json:"minLength,omitempty"`
}

type authenticationFactorPlan struct {
	IdentityProvider basetypes.ObjectValue `tfsdk:"identity_provider"`
	Method           types.String          `tfsdk:"method"`
	Passkey          basetypes.ObjectValue `tfsdk:"passkey"`
	PinCode          basetypes.ObjectValue `tfsdk:"pin_code"`
}

// authenticationFactorWire is the collapsed form of the spec's discriminated
// union (oneOf pinCode|passkey|identityProvider on "method"). Terraform has no sum
// type, so the schema carries the discriminator plus all three variants as
// optional; only the one matching method is populated on the wire.
type authenticationFactorWire struct {
	Method           string                `json:"method"`
	IdentityProvider *identityProviderWire `json:"identityProvider,omitempty"`
	Passkey          *passkeyWire          `json:"passkey,omitempty"`
	PinCode          *pinCodeWire          `json:"pinCode,omitempty"`
}

func authenticationFactorToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *authenticationFactorWire {
	if !isKnown(o) {
		return nil
	}
	var p authenticationFactorPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &authenticationFactorWire{Method: p.Method.ValueString()}
	opts := basetypes.ObjectAsOptions{}

	if isKnown(p.IdentityProvider) {
		var v identityProviderPlan
		diags.Append(p.IdentityProvider.As(ctx, &v, opts)...)
		w.IdentityProvider = &identityProviderWire{
			AuthProfileId:         strPtr(v.AuthProfileId),
			ForceReauthentication: bPtr(v.ForceReauthentication),
			Incognito:             bPtr(v.Incognito),
			ProfileSource:         strPtr(v.ProfileSource),
		}
	}
	if isKnown(p.Passkey) {
		var v passkeyPlan
		diags.Append(p.Passkey.As(ctx, &v, opts)...)
		w.Passkey = &passkeyWire{
			ExternalAuthenticator: v.ExternalAuthenticator.ValueBool(),
			InternalAuthenticator: v.InternalAuthenticator.ValueBool(),
		}
	}
	if isKnown(p.PinCode) {
		var v pinCodePlan
		diags.Append(p.PinCode.As(ctx, &v, opts)...)
		w.PinCode = &pinCodeWire{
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

type blockExtensionsByPermissionsWire struct {
	Action             string   `json:"action"`
	BlockedPermissions []string `json:"blockedPermissions,omitempty"`
}

func blockExtensionsByPermissionsToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *blockExtensionsByPermissionsWire {
	if !isKnown(o) {
		return nil
	}
	var p blockExtensionsByPermissionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &blockExtensionsByPermissionsWire{
		Action:             p.Action.ValueString(),
		BlockedPermissions: strs(ctx, p.BlockedPermissions, diags),
	}
}

type browserLockPlan struct {
	Action             types.String `tfsdk:"action"`
	IdleTimeoutMinutes types.Int64  `tfsdk:"idle_timeout_minutes"`
}

type browserLockWire struct {
	Action             string `json:"action"`
	IdleTimeoutMinutes *int64 `json:"idleTimeoutMinutes,omitempty"`
}

func browserLockToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *browserLockWire {
	if !isKnown(o) {
		return nil
	}
	var p browserLockPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &browserLockWire{
		Action:             p.Action.ValueString(),
		IdleTimeoutMinutes: iPtr(p.IdleTimeoutMinutes),
	}
}

type browserSelfProtectionPlan struct {
	Action      types.String `tfsdk:"action"`
	Enforcement types.String `tfsdk:"enforcement"`
}

type browserSelfProtectionWire struct {
	Action      string  `json:"action"`
	Enforcement *string `json:"enforcement,omitempty"`
}

func browserSelfProtectionToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *browserSelfProtectionWire {
	if !isKnown(o) {
		return nil
	}
	var p browserSelfProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &browserSelfProtectionWire{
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

type concurrentNumberOfDevicesWire struct {
	Action            string  `json:"action"`
	LimitMode         *string `json:"limitMode,omitempty"`
	MaxDesktopDevices *int64  `json:"maxDesktopDevices,omitempty"`
	MaxMobileDevices  *int64  `json:"maxMobileDevices,omitempty"`
	MaxTotalDevices   *int64  `json:"maxTotalDevices,omitempty"`
}

func concurrentNumberOfDevicesToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *concurrentNumberOfDevicesWire {
	if !isKnown(o) {
		return nil
	}
	var p concurrentNumberOfDevicesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &concurrentNumberOfDevicesWire{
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

type cookiesWire struct {
	Action          string   `json:"action"`
	ExcludedDomains []string `json:"excludedDomains,omitempty"`
	IncludedDomains []string `json:"includedDomains,omitempty"`
}

func cookiesToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *cookiesWire {
	if !isKnown(o) {
		return nil
	}
	var p cookiesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &cookiesWire{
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

type dnsOverHttpsWire struct {
	Action      string  `json:"action"`
	AdnsEnabled *bool   `json:"adnsEnabled,omitempty"`
	FailureMode *string `json:"failureMode,omitempty"`
	ResolverUrl *string `json:"resolverUrl,omitempty"`
}

func dnsOverHttpsToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *dnsOverHttpsWire {
	if !isKnown(o) {
		return nil
	}
	var p dnsOverHttpsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &dnsOverHttpsWire{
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

type enhancedTrackingProtectionWire struct {
	Action         string   `json:"action"`
	ExcludeDomains []string `json:"excludeDomains,omitempty"`
}

func enhancedTrackingProtectionToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *enhancedTrackingProtectionWire {
	if !isKnown(o) {
		return nil
	}
	var p enhancedTrackingProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &enhancedTrackingProtectionWire{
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

type flushBrowserDataWire struct {
	Action        string   `json:"action"`
	DataTypes     []string `json:"dataTypes,omitempty"`
	IntervalHours *int64   `json:"intervalHours,omitempty"`
	Trigger       *string  `json:"trigger,omitempty"`
}

func flushBrowserDataToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *flushBrowserDataWire {
	if !isKnown(o) {
		return nil
	}
	var p flushBrowserDataPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &flushBrowserDataWire{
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

type forceHttpsWire struct {
	Action          string   `json:"action"`
	BlockBypass     *bool    `json:"blockBypass,omitempty"`
	ExcludedDomains []string `json:"excludedDomains,omitempty"`
}

func forceHttpsToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *forceHttpsWire {
	if !isKnown(o) {
		return nil
	}
	var p forceHttpsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &forceHttpsWire{
		Action:          p.Action.ValueString(),
		BlockBypass:     bPtr(p.BlockBypass),
		ExcludedDomains: strs(ctx, p.ExcludedDomains, diags),
	}
}

type ieSitePlan struct {
	DocumentMode types.String `tfsdk:"document_mode"`
	Url          types.String `tfsdk:"url"`
}

type ieSiteWire struct {
	DocumentMode *string `json:"documentMode,omitempty"`
	Url          string  `json:"url"`
}

type internetExplorerCompatibilityModePlan struct {
	Sites types.List `tfsdk:"sites"`
}

type internetExplorerCompatibilityModeWire struct {
	Sites []ieSiteWire `json:"sites"`
}

func internetExplorerCompatibilityModeToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *internetExplorerCompatibilityModeWire {
	if !isKnown(o) {
		return nil
	}
	var p internetExplorerCompatibilityModePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &internetExplorerCompatibilityModeWire{}
	for _, s := range objs[ieSitePlan](ctx, p.Sites, diags) {
		w.Sites = append(w.Sites, ieSiteWire{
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

type keyloggingProtectionWire struct {
	Action                string `json:"action"`
	PreventSimulatedInput *bool  `json:"preventSimulatedInput,omitempty"`
}

func keyloggingProtectionToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *keyloggingProtectionWire {
	if !isKnown(o) {
		return nil
	}
	var p keyloggingProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &keyloggingProtectionWire{
		Action:                p.Action.ValueString(),
		PreventSimulatedInput: bPtr(p.PreventSimulatedInput),
	}
}

type launchExceptionPlan struct {
	Action          types.String `tfsdk:"action"`
	Name            types.String `tfsdk:"name"`
	ProtocolSchemes types.List   `tfsdk:"protocol_schemes"`
}

type launchExceptionWire struct {
	Action          string   `json:"action"`
	Name            string   `json:"name"`
	ProtocolSchemes []string `json:"protocolSchemes"`
}

type launchingExternalApplicationsPlan struct {
	Action     types.String `tfsdk:"action"`
	Exceptions types.List   `tfsdk:"exceptions"`
}

type launchingExternalApplicationsWire struct {
	Action     string                `json:"action"`
	Exceptions []launchExceptionWire `json:"exceptions,omitempty"`
}

func launchingExternalApplicationsToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *launchingExternalApplicationsWire {
	if !isKnown(o) {
		return nil
	}
	var p launchingExternalApplicationsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &launchingExternalApplicationsWire{Action: p.Action.ValueString()}
	for _, e := range objs[launchExceptionPlan](ctx, p.Exceptions, diags) {
		w.Exceptions = append(w.Exceptions, launchExceptionWire{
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

type legacyPasswordManagerWire struct {
	Action                    string  `json:"action"`
	DisablePasswordExport     *bool   `json:"disablePasswordExport,omitempty"`
	MfaPromptFrequencyMinutes *int64  `json:"mfaPromptFrequencyMinutes,omitempty"`
	MfaRequired               *bool   `json:"mfaRequired,omitempty"`
	UsePersonalStore          *bool   `json:"usePersonalStore,omitempty"`
	UseVaultStore             *bool   `json:"useVaultStore,omitempty"`
	VaultPermissions          *string `json:"vaultPermissions,omitempty"`
}

func legacyPasswordManagerToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *legacyPasswordManagerWire {
	if !isKnown(o) {
		return nil
	}
	var p legacyPasswordManagerPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &legacyPasswordManagerWire{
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

type localNetworkAccessRestrictionsWire struct {
	Action    string   `json:"action"`
	AllowList []string `json:"allowList,omitempty"`
	BlockList []string `json:"blockList,omitempty"`
}

func localNetworkAccessRestrictionsToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *localNetworkAccessRestrictionsWire {
	if !isKnown(o) {
		return nil
	}
	var p localNetworkAccessRestrictionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &localNetworkAccessRestrictionsWire{
		Action:    p.Action.ValueString(),
		AllowList: strs(ctx, p.AllowList, diags),
		BlockList: strs(ctx, p.BlockList, diags),
	}
}

type openLinksInExternalAppsPlan struct {
	Action      types.String `tfsdk:"action"`
	AllowedApps types.List   `tfsdk:"allowed_apps"`
}

type openLinksInExternalAppsWire struct {
	Action      string   `json:"action"`
	AllowedApps []string `json:"allowedApps,omitempty"`
}

func openLinksInExternalAppsToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *openLinksInExternalAppsWire {
	if !isKnown(o) {
		return nil
	}
	var p openLinksInExternalAppsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &openLinksInExternalAppsWire{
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

type passwordManagerWire struct {
	Action                    string `json:"action"`
	MfaPromptFrequencyMinutes *int64 `json:"mfaPromptFrequencyMinutes,omitempty"`
	MfaRequired               *bool  `json:"mfaRequired,omitempty"`
	SharingEnabled            *bool  `json:"sharingEnabled,omitempty"`
}

func passwordManagerToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *passwordManagerWire {
	if !isKnown(o) {
		return nil
	}
	var p passwordManagerPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &passwordManagerWire{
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

type sessionRefreshWire struct {
	Action             string  `json:"action"`
	InactivityTimeout  *string `json:"inactivityTimeout,omitempty"`
	MaxSessionDuration *string `json:"maxSessionDuration,omitempty"`
	OnBrowserClosed    *bool   `json:"onBrowserClosed,omitempty"`
}

func sessionRefreshToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *sessionRefreshWire {
	if !isKnown(o) {
		return nil
	}
	var p sessionRefreshPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &sessionRefreshWire{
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

type certificateWire struct {
	Content string `json:"content"`
	Name    string `json:"name"`
}

type trustedCertificateAuthoritiesPlan struct {
	AdditionalCertificates types.List   `tfsdk:"additional_certificates"`
	Mode                   types.String `tfsdk:"mode"`
}

type trustedCertificateAuthoritiesWire struct {
	AdditionalCertificates []certificateWire `json:"additionalCertificates,omitempty"`
	Mode                   *string           `json:"mode,omitempty"`
}

func trustedCertificateAuthoritiesToWire(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *trustedCertificateAuthoritiesWire {
	if !isKnown(o) {
		return nil
	}
	var p trustedCertificateAuthoritiesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	w := &trustedCertificateAuthoritiesWire{Mode: strPtr(p.Mode)}
	for _, c := range objs[certificatePlan](ctx, p.AdditionalCertificates, diags) {
		w.AdditionalCertificates = append(w.AdditionalCertificates, certificateWire{
			Content: c.Content.ValueString(),
			Name:    c.Name.ValueString(),
		})
	}
	return w
}

// --- the controls payload -------------------------------------------------

// controlsWire is the `controls` object. Every field is omitempty: the API takes
// only the controls actually configured, and requires at least one
// (minProperties: 1).
type controlsWire struct {
	AdvancedBrowserProtection         *actionWire                            `json:"advancedBrowserProtection,omitempty"`
	AllowedOrBlockedExtensions        *allowedOrBlockedExtensionsWire        `json:"allowedOrBlockedExtensions,omitempty"`
	AllowedPrinters                   *allowedPrintersWire                   `json:"allowedPrinters,omitempty"`
	AuthenticationFactor              *authenticationFactorWire              `json:"authenticationFactor,omitempty"`
	AuthenticationServerAllowlist     *includedDomainsWire                   `json:"authenticationServerAllowlist,omitempty"`
	AutofillOfCreditCards             *actionWire                            `json:"autofillOfCreditCards,omitempty"`
	AutofillOfForms                   *actionWire                            `json:"autofillOfForms,omitempty"`
	BasicAuthenticationOverHttp       *actionWire                            `json:"basicAuthenticationOverHttp,omitempty"`
	BlockExtensionsByPermissions      *blockExtensionsByPermissionsWire      `json:"blockExtensionsByPermissions,omitempty"`
	BrowserHistory                    *actionWire                            `json:"browserHistory,omitempty"`
	BrowserLock                       *browserLockWire                       `json:"browserLock,omitempty"`
	BrowserSelfProtection             *browserSelfProtectionWire             `json:"browserSelfProtection,omitempty"`
	Cast                              *actionWire                            `json:"cast,omitempty"`
	ConcurrentNumberOfDevices         *concurrentNumberOfDevicesWire         `json:"concurrentNumberOfDevices,omitempty"`
	Cookies                           *cookiesWire                           `json:"cookies,omitempty"`
	CookiesProtection                 *actionWire                            `json:"cookiesProtection,omitempty"`
	DeveloperToolsForExtensions       *actionWire                            `json:"developerToolsForExtensions,omitempty"`
	DnsOverHttps                      *dnsOverHttpsWire                      `json:"dnsOverHttps,omitempty"`
	EndProcessViaTaskManager          *actionWire                            `json:"endProcessViaTaskManager,omitempty"`
	EnhancedTrackingProtection        *enhancedTrackingProtectionWire        `json:"enhancedTrackingProtection,omitempty"`
	FileSystemApi                     *actionWire                            `json:"fileSystemApi,omitempty"`
	FlushBrowserData                  *flushBrowserDataWire                  `json:"flushBrowserData,omitempty"`
	ForceHttps                        *forceHttpsWire                        `json:"forceHttps,omitempty"`
	GoogleCloudPrint                  *actionWire                            `json:"googleCloudPrint,omitempty"`
	HardwareBackedKeysProtection      *actionWire                            `json:"hardwareBackedKeysProtection,omitempty"`
	HideSensitiveDataFromExtensions   *actionWire                            `json:"hideSensitiveDataFromExtensions,omitempty"`
	InternetExplorerCompatibilityMode *internetExplorerCompatibilityModeWire `json:"internetExplorerCompatibilityMode,omitempty"`
	JavaScriptRunningFromOmnibox      *actionWire                            `json:"javaScriptRunningFromOmnibox,omitempty"`
	JavaScriptV8JitAndWebAssembly     *excludedDomainsWire                   `json:"javaScriptV8JitAndWebAssembly,omitempty"`
	KerberosDelegationAllowlist       *includedDomainsWire                   `json:"kerberosDelegationAllowlist,omitempty"`
	KeyloggingProtection              *keyloggingProtectionWire              `json:"keyloggingProtection,omitempty"`
	LaunchingExternalApplications     *launchingExternalApplicationsWire     `json:"launchingExternalApplications,omitempty"`
	LegacyPasswordManager             *legacyPasswordManagerWire             `json:"legacyPasswordManager,omitempty"`
	LocalFonts                        *actionWire                            `json:"localFonts,omitempty"`
	LocalNetworkAccessRestrictions    *localNetworkAccessRestrictionsWire    `json:"localNetworkAccessRestrictions,omitempty"`
	MobilePasswordSaving              *actionWire                            `json:"mobilePasswordSaving,omitempty"`
	NativeMessagingHosts              *actionWire                            `json:"nativeMessagingHosts,omitempty"`
	Notifications                     *excludedDomainsWire                   `json:"notifications,omitempty"`
	OpenLinksInExternalApps           *openLinksInExternalAppsWire           `json:"openLinksInExternalApps,omitempty"`
	PagesWithInsecureContent          *excludedDomainsWire                   `json:"pagesWithInsecureContent,omitempty"`
	PagesWithSslErrors                *actionWire                            `json:"pagesWithSslErrors,omitempty"`
	PasswordManager                   *passwordManagerWire                   `json:"passwordManager,omitempty"`
	Pdfium                            *actionWire                            `json:"pdfium,omitempty"`
	Popups                            *excludedDomainsWire                   `json:"popups,omitempty"`
	PostQuantumKeySecurity            *actionWire                            `json:"postQuantumKeySecurity,omitempty"`
	PrintPreview                      *actionWire                            `json:"printPreview,omitempty"`
	QuicProtocol                      *actionWire                            `json:"quicProtocol,omitempty"`
	RemoteDebugging                   *actionWire                            `json:"remoteDebugging,omitempty"`
	RemoteHostFirewallTraversal       *actionWire                            `json:"remoteHostFirewallTraversal,omitempty"`
	RestrictExtensionHostPermissions  *includedDomainsWire                   `json:"restrictExtensionHostPermissions,omitempty"`
	SensorsApi                        *actionWire                            `json:"sensorsApi,omitempty"`
	SessionRefresh                    *sessionRefreshWire                    `json:"sessionRefresh,omitempty"`
	StrictOriginIsolation             *actionWire                            `json:"strictOriginIsolation,omitempty"`
	ThirdPartyCookies                 *actionWire                            `json:"thirdPartyCookies,omitempty"`
	TrustedCertificateAuthorities     *trustedCertificateAuthoritiesWire     `json:"trustedCertificateAuthorities,omitempty"`
	UserDataDirectoryProtection       *actionWire                            `json:"userDataDirectoryProtection,omitempty"`
	WebBluetoothApi                   *actionWire                            `json:"webBluetoothApi,omitempty"`
	WebClipboardApi                   *actionWire                            `json:"webClipboardApi,omitempty"`
	WebGlApi                          *actionWire                            `json:"webGlApi,omitempty"`
	WebHidApi                         *actionWire                            `json:"webHidApi,omitempty"`
	WebRtc                            *excludedDomainsWire                   `json:"webRtc,omitempty"`
	WebSerialApi                      *actionWire                            `json:"webSerialApi,omitempty"`
	WebUsbApi                         *actionWire                            `json:"webUsbApi,omitempty"`
}

// controlsToWire translates the planned controls object into the payload.
// Returns nil when no control is set, which the caller reports as an error —
// the API requires at least one.
func controlsToWire(ctx context.Context, c gen.ControlsValue, diags *diag.Diagnostics) *controlsWire {
	if c.IsNull() || c.IsUnknown() {
		return nil
	}
	return &controlsWire{
		AdvancedBrowserProtection:         actionToWire(ctx, c.AdvancedBrowserProtection, diags),
		AllowedOrBlockedExtensions:        allowedOrBlockedExtensionsToWire(ctx, c.AllowedOrBlockedExtensions, diags),
		AllowedPrinters:                   allowedPrintersToWire(ctx, c.AllowedPrinters, diags),
		AuthenticationFactor:              authenticationFactorToWire(ctx, c.AuthenticationFactor, diags),
		AuthenticationServerAllowlist:     includedDomainsToWire(ctx, c.AuthenticationServerAllowlist, diags),
		AutofillOfCreditCards:             actionToWire(ctx, c.AutofillOfCreditCards, diags),
		AutofillOfForms:                   actionToWire(ctx, c.AutofillOfForms, diags),
		BasicAuthenticationOverHttp:       actionToWire(ctx, c.BasicAuthenticationOverHttp, diags),
		BlockExtensionsByPermissions:      blockExtensionsByPermissionsToWire(ctx, c.BlockExtensionsByPermissions, diags),
		BrowserHistory:                    actionToWire(ctx, c.BrowserHistory, diags),
		BrowserLock:                       browserLockToWire(ctx, c.BrowserLock, diags),
		BrowserSelfProtection:             browserSelfProtectionToWire(ctx, c.BrowserSelfProtection, diags),
		Cast:                              actionToWire(ctx, c.Cast, diags),
		ConcurrentNumberOfDevices:         concurrentNumberOfDevicesToWire(ctx, c.ConcurrentNumberOfDevices, diags),
		Cookies:                           cookiesToWire(ctx, c.Cookies, diags),
		CookiesProtection:                 actionToWire(ctx, c.CookiesProtection, diags),
		DeveloperToolsForExtensions:       actionToWire(ctx, c.DeveloperToolsForExtensions, diags),
		DnsOverHttps:                      dnsOverHttpsToWire(ctx, c.DnsOverHttps, diags),
		EndProcessViaTaskManager:          actionToWire(ctx, c.EndProcessViaTaskManager, diags),
		EnhancedTrackingProtection:        enhancedTrackingProtectionToWire(ctx, c.EnhancedTrackingProtection, diags),
		FileSystemApi:                     actionToWire(ctx, c.FileSystemApi, diags),
		FlushBrowserData:                  flushBrowserDataToWire(ctx, c.FlushBrowserData, diags),
		ForceHttps:                        forceHttpsToWire(ctx, c.ForceHttps, diags),
		GoogleCloudPrint:                  actionToWire(ctx, c.GoogleCloudPrint, diags),
		HardwareBackedKeysProtection:      actionToWire(ctx, c.HardwareBackedKeysProtection, diags),
		HideSensitiveDataFromExtensions:   actionToWire(ctx, c.HideSensitiveDataFromExtensions, diags),
		InternetExplorerCompatibilityMode: internetExplorerCompatibilityModeToWire(ctx, c.InternetExplorerCompatibilityMode, diags),
		JavaScriptRunningFromOmnibox:      actionToWire(ctx, c.JavaScriptRunningFromOmnibox, diags),
		JavaScriptV8JitAndWebAssembly:     excludedDomainsToWire(ctx, c.JavaScriptV8jitAndWebAssembly, diags),
		KerberosDelegationAllowlist:       includedDomainsToWire(ctx, c.KerberosDelegationAllowlist, diags),
		KeyloggingProtection:              keyloggingProtectionToWire(ctx, c.KeyloggingProtection, diags),
		LaunchingExternalApplications:     launchingExternalApplicationsToWire(ctx, c.LaunchingExternalApplications, diags),
		LegacyPasswordManager:             legacyPasswordManagerToWire(ctx, c.LegacyPasswordManager, diags),
		LocalFonts:                        actionToWire(ctx, c.LocalFonts, diags),
		LocalNetworkAccessRestrictions:    localNetworkAccessRestrictionsToWire(ctx, c.LocalNetworkAccessRestrictions, diags),
		MobilePasswordSaving:              actionToWire(ctx, c.MobilePasswordSaving, diags),
		NativeMessagingHosts:              actionToWire(ctx, c.NativeMessagingHosts, diags),
		Notifications:                     excludedDomainsToWire(ctx, c.Notifications, diags),
		OpenLinksInExternalApps:           openLinksInExternalAppsToWire(ctx, c.OpenLinksInExternalApps, diags),
		PagesWithInsecureContent:          excludedDomainsToWire(ctx, c.PagesWithInsecureContent, diags),
		PagesWithSslErrors:                actionToWire(ctx, c.PagesWithSslErrors, diags),
		PasswordManager:                   passwordManagerToWire(ctx, c.PasswordManager, diags),
		Pdfium:                            actionToWire(ctx, c.Pdfium, diags),
		Popups:                            excludedDomainsToWire(ctx, c.Popups, diags),
		PostQuantumKeySecurity:            actionToWire(ctx, c.PostQuantumKeySecurity, diags),
		PrintPreview:                      actionToWire(ctx, c.PrintPreview, diags),
		QuicProtocol:                      actionToWire(ctx, c.QuicProtocol, diags),
		RemoteDebugging:                   actionToWire(ctx, c.RemoteDebugging, diags),
		RemoteHostFirewallTraversal:       actionToWire(ctx, c.RemoteHostFirewallTraversal, diags),
		RestrictExtensionHostPermissions:  includedDomainsToWire(ctx, c.RestrictExtensionHostPermissions, diags),
		SensorsApi:                        actionToWire(ctx, c.SensorsApi, diags),
		SessionRefresh:                    sessionRefreshToWire(ctx, c.SessionRefresh, diags),
		StrictOriginIsolation:             actionToWire(ctx, c.StrictOriginIsolation, diags),
		ThirdPartyCookies:                 actionToWire(ctx, c.ThirdPartyCookies, diags),
		TrustedCertificateAuthorities:     trustedCertificateAuthoritiesToWire(ctx, c.TrustedCertificateAuthorities, diags),
		UserDataDirectoryProtection:       actionToWire(ctx, c.UserDataDirectoryProtection, diags),
		WebBluetoothApi:                   actionToWire(ctx, c.WebBluetoothApi, diags),
		WebClipboardApi:                   actionToWire(ctx, c.WebClipboardApi, diags),
		WebGlApi:                          actionToWire(ctx, c.WebGlApi, diags),
		WebHidApi:                         actionToWire(ctx, c.WebHidApi, diags),
		WebRtc:                            excludedDomainsToWire(ctx, c.WebRtc, diags),
		WebSerialApi:                      actionToWire(ctx, c.WebSerialApi, diags),
		WebUsbApi:                         actionToWire(ctx, c.WebUsbApi, diags),
	}
}
