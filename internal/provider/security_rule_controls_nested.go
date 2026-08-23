// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
)

// The five controls that nest further: four with lists of objects, and
// authentication_factor, whose schema is a flattened discriminated union.
// Conventions are the same as security_rule_controls.go.

// ------------------------------------------------- allowed_or_blocked_extensions

type extensionRefPlan struct {
	Id types.String `tfsdk:"id"`
}

type extensionRefBody struct {
	Id string `json:"id"`
}

type allowedOrBlockedExtensionsPlan struct {
	BlockUnknownRisk types.Bool   `tfsdk:"block_unknown_risk"`
	Extensions       types.List   `tfsdk:"extensions"`
	Mode             types.String `tfsdk:"mode"`
	RiskLevel        types.String `tfsdk:"risk_level"`
}

type allowedOrBlockedExtensionsBody struct {
	BlockUnknownRisk *bool              `json:"blockUnknownRisk,omitempty"`
	Extensions       []extensionRefBody `json:"extensions,omitempty"`
	Mode             string             `json:"mode"`
	RiskLevel        *string            `json:"riskLevel,omitempty"`
}

func allowedOrBlockedExtensionsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *allowedOrBlockedExtensionsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p allowedOrBlockedExtensionsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &allowedOrBlockedExtensionsBody{Mode: p.Mode.ValueString()}
	if !p.BlockUnknownRisk.IsNull() && !p.BlockUnknownRisk.IsUnknown() {
		v := p.BlockUnknownRisk.ValueBool()
		b.BlockUnknownRisk = &v
	}
	if !p.RiskLevel.IsNull() && !p.RiskLevel.IsUnknown() {
		v := p.RiskLevel.ValueString()
		b.RiskLevel = &v
	}
	if !p.Extensions.IsNull() && !p.Extensions.IsUnknown() {
		var refs []extensionRefPlan
		diags.Append(p.Extensions.ElementsAs(ctx, &refs, false)...)
		for _, r := range refs {
			b.Extensions = append(b.Extensions, extensionRefBody{Id: r.Id.ValueString()})
		}
	}
	return b
}

func allowedOrBlockedExtensionsToState(ctx context.Context, sent, got *allowedOrBlockedExtensionsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	blockUnknown := b.BlockUnknownRisk
	if blockUnknown == nil && sent != nil {
		blockUnknown = sent.BlockUnknownRisk
	}
	riskLevel := b.RiskLevel
	if riskLevel == nil && sent != nil {
		riskLevel = sent.RiskLevel
	}
	refs := b.Extensions
	if refs == nil && sent != nil {
		refs = sent.Extensions
	}

	blockUnknownValue := types.BoolNull()
	if blockUnknown != nil {
		blockUnknownValue = types.BoolValue(*blockUnknown)
	}
	riskLevelValue := types.StringNull()
	if riskLevel != nil {
		riskLevelValue = types.StringValue(*riskLevel)
	}

	refTypes := gen.ExtensionsValue{}.AttributeTypes(ctx)
	refElem := gen.ExtensionsValue{}.Type(ctx)
	extensions := types.ListNull(refElem)
	if refs != nil {
		elems := make([]attr.Value, 0, len(refs))
		for _, r := range refs {
			ov, d := gen.NewExtensionsValue(refTypes, map[string]attr.Value{
				"id": types.StringValue(r.Id),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(refElem, elems)
		diags.Append(d...)
		extensions = lv
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"block_unknown_risk": blockUnknownValue,
		"extensions":         extensions,
		"mode":               types.StringValue(b.Mode),
		"risk_level":         riskLevelValue,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- authentication_factor

type identityProviderPlan struct {
	AuthProfileId         types.String `tfsdk:"auth_profile_id"`
	ForceReauthentication types.Bool   `tfsdk:"force_reauthentication"`
	Incognito             types.Bool   `tfsdk:"incognito"`
	ProfileSource         types.String `tfsdk:"profile_source"`
}

type identityProviderBody struct {
	AuthProfileId         *string `json:"authProfileId,omitempty"`
	ForceReauthentication *bool   `json:"forceReauthentication,omitempty"`
	Incognito             *bool   `json:"incognito,omitempty"`
	ProfileSource         *string `json:"profileSource,omitempty"`
}

type passkeyPlan struct {
	ExternalAuthenticator types.Bool `tfsdk:"external_authenticator"`
	InternalAuthenticator types.Bool `tfsdk:"internal_authenticator"`
}

type passkeyBody struct {
	ExternalAuthenticator bool `json:"externalAuthenticator"`
	InternalAuthenticator bool `json:"internalAuthenticator"`
}

type pinCodePlan struct {
	MaxFailedAttempts types.Int64 `tfsdk:"max_failed_attempts"`
	MinLength         types.Int64 `tfsdk:"min_length"`
}

type pinCodeBody struct {
	MaxFailedAttempts *int64 `json:"maxFailedAttempts,omitempty"`
	MinLength         *int64 `json:"minLength,omitempty"`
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
// optional, and only the selected one is populated.
type authenticationFactorBody struct {
	Method           string                `json:"method"`
	IdentityProvider *identityProviderBody `json:"identityProvider,omitempty"`
	Passkey          *passkeyBody          `json:"passkey,omitempty"`
	PinCode          *pinCodeBody          `json:"pinCode,omitempty"`
}

func authenticationFactorToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *authenticationFactorBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p authenticationFactorPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	b := &authenticationFactorBody{Method: p.Method.ValueString()}

	if !p.IdentityProvider.IsNull() && !p.IdentityProvider.IsUnknown() {
		var idp identityProviderPlan
		diags.Append(p.IdentityProvider.As(ctx, &idp, basetypes.ObjectAsOptions{})...)
		out := &identityProviderBody{}
		if !idp.AuthProfileId.IsNull() && !idp.AuthProfileId.IsUnknown() {
			v := idp.AuthProfileId.ValueString()
			out.AuthProfileId = &v
		}
		if !idp.ForceReauthentication.IsNull() && !idp.ForceReauthentication.IsUnknown() {
			v := idp.ForceReauthentication.ValueBool()
			out.ForceReauthentication = &v
		}
		if !idp.Incognito.IsNull() && !idp.Incognito.IsUnknown() {
			v := idp.Incognito.ValueBool()
			out.Incognito = &v
		}
		if !idp.ProfileSource.IsNull() && !idp.ProfileSource.IsUnknown() {
			v := idp.ProfileSource.ValueString()
			out.ProfileSource = &v
		}
		b.IdentityProvider = out
	}

	if !p.Passkey.IsNull() && !p.Passkey.IsUnknown() {
		var pk passkeyPlan
		diags.Append(p.Passkey.As(ctx, &pk, basetypes.ObjectAsOptions{})...)
		b.Passkey = &passkeyBody{
			ExternalAuthenticator: pk.ExternalAuthenticator.ValueBool(),
			InternalAuthenticator: pk.InternalAuthenticator.ValueBool(),
		}
	}

	if !p.PinCode.IsNull() && !p.PinCode.IsUnknown() {
		var pc pinCodePlan
		diags.Append(p.PinCode.As(ctx, &pc, basetypes.ObjectAsOptions{})...)
		out := &pinCodeBody{}
		if !pc.MaxFailedAttempts.IsNull() && !pc.MaxFailedAttempts.IsUnknown() {
			v := pc.MaxFailedAttempts.ValueInt64()
			out.MaxFailedAttempts = &v
		}
		if !pc.MinLength.IsNull() && !pc.MinLength.IsUnknown() {
			v := pc.MinLength.ValueInt64()
			out.MinLength = &v
		}
		b.PinCode = out
	}

	return b
}

func authenticationFactorToState(ctx context.Context, sent, got *authenticationFactorBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	idpBody := b.IdentityProvider
	if idpBody == nil && sent != nil {
		idpBody = sent.IdentityProvider
	}
	passkeyBodyValue := b.Passkey
	if passkeyBodyValue == nil && sent != nil {
		passkeyBodyValue = sent.Passkey
	}
	pinBody := b.PinCode
	if pinBody == nil && sent != nil {
		pinBody = sent.PinCode
	}

	idpTypes := gen.IdentityProviderValue{}.AttributeTypes(ctx)
	idp := types.ObjectNull(idpTypes)
	if idpBody != nil {
		authProfileId := types.StringNull()
		if idpBody.AuthProfileId != nil {
			authProfileId = types.StringValue(*idpBody.AuthProfileId)
		}
		forceReauth := types.BoolNull()
		if idpBody.ForceReauthentication != nil {
			forceReauth = types.BoolValue(*idpBody.ForceReauthentication)
		}
		incognito := types.BoolNull()
		if idpBody.Incognito != nil {
			incognito = types.BoolValue(*idpBody.Incognito)
		}
		profileSource := types.StringNull()
		if idpBody.ProfileSource != nil {
			profileSource = types.StringValue(*idpBody.ProfileSource)
		}
		ov, d := types.ObjectValue(idpTypes, map[string]attr.Value{
			"auth_profile_id":        authProfileId,
			"force_reauthentication": forceReauth,
			"incognito":              incognito,
			"profile_source":         profileSource,
		})
		diags.Append(d...)
		idp = ov
	}

	passkeyTypes := gen.PasskeyValue{}.AttributeTypes(ctx)
	passkey := types.ObjectNull(passkeyTypes)
	if passkeyBodyValue != nil {
		ov, d := types.ObjectValue(passkeyTypes, map[string]attr.Value{
			"external_authenticator": types.BoolValue(passkeyBodyValue.ExternalAuthenticator),
			"internal_authenticator": types.BoolValue(passkeyBodyValue.InternalAuthenticator),
		})
		diags.Append(d...)
		passkey = ov
	}

	pinTypes := gen.PinCodeValue{}.AttributeTypes(ctx)
	pin := types.ObjectNull(pinTypes)
	if pinBody != nil {
		maxFailed := types.Int64Null()
		if pinBody.MaxFailedAttempts != nil {
			maxFailed = types.Int64Value(*pinBody.MaxFailedAttempts)
		}
		minLength := types.Int64Null()
		if pinBody.MinLength != nil {
			minLength = types.Int64Value(*pinBody.MinLength)
		}
		ov, d := types.ObjectValue(pinTypes, map[string]attr.Value{
			"max_failed_attempts": maxFailed,
			"min_length":          minLength,
		})
		diags.Append(d...)
		pin = ov
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"identity_provider": idp,
		"method":            types.StringValue(b.Method),
		"passkey":           passkey,
		"pin_code":          pin,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------- internet_explorer_compatibility_mode

type ieSitePlan struct {
	DocumentMode types.String `tfsdk:"document_mode"`
	Url          types.String `tfsdk:"url"`
}

type ieSiteBody struct {
	DocumentMode *string `json:"documentMode,omitempty"`
	Url          string  `json:"url"`
}

type internetExplorerCompatibilityModePlan struct {
	Sites types.List `tfsdk:"sites"`
}

type internetExplorerCompatibilityModeBody struct {
	Sites []ieSiteBody `json:"sites"`
}

func internetExplorerCompatibilityModeToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *internetExplorerCompatibilityModeBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p internetExplorerCompatibilityModePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &internetExplorerCompatibilityModeBody{}
	if !p.Sites.IsNull() && !p.Sites.IsUnknown() {
		var sites []ieSitePlan
		diags.Append(p.Sites.ElementsAs(ctx, &sites, false)...)
		for _, s := range sites {
			site := ieSiteBody{Url: s.Url.ValueString()}
			if !s.DocumentMode.IsNull() && !s.DocumentMode.IsUnknown() {
				v := s.DocumentMode.ValueString()
				site.DocumentMode = &v
			}
			b.Sites = append(b.Sites, site)
		}
	}
	return b
}

func internetExplorerCompatibilityModeToState(ctx context.Context, sent, got *internetExplorerCompatibilityModeBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	siteBodies := b.Sites
	if siteBodies == nil && sent != nil {
		siteBodies = sent.Sites
	}

	siteTypes := gen.SitesValue{}.AttributeTypes(ctx)
	siteElem := gen.SitesValue{}.Type(ctx)
	sites := types.ListNull(siteElem)
	if siteBodies != nil {
		elems := make([]attr.Value, 0, len(siteBodies))
		for _, s := range siteBodies {
			documentMode := types.StringNull()
			if s.DocumentMode != nil {
				documentMode = types.StringValue(*s.DocumentMode)
			}
			ov, d := gen.NewSitesValue(siteTypes, map[string]attr.Value{
				"document_mode": documentMode,
				"url":           types.StringValue(s.Url),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(siteElem, elems)
		diags.Append(d...)
		sites = lv
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"sites": sites,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------- launching_external_applications

type launchExceptionPlan struct {
	Action          types.String `tfsdk:"action"`
	Name            types.String `tfsdk:"name"`
	ProtocolSchemes types.List   `tfsdk:"protocol_schemes"`
}

type launchExceptionBody struct {
	Action          string   `json:"action"`
	Name            string   `json:"name"`
	ProtocolSchemes []string `json:"protocolSchemes"`
}

type launchingExternalApplicationsPlan struct {
	Action     types.String `tfsdk:"action"`
	Exceptions types.List   `tfsdk:"exceptions"`
}

type launchingExternalApplicationsBody struct {
	Action     string                `json:"action"`
	Exceptions []launchExceptionBody `json:"exceptions,omitempty"`
}

func launchingExternalApplicationsToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *launchingExternalApplicationsBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p launchingExternalApplicationsPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &launchingExternalApplicationsBody{Action: p.Action.ValueString()}
	if !p.Exceptions.IsNull() && !p.Exceptions.IsUnknown() {
		var exceptions []launchExceptionPlan
		diags.Append(p.Exceptions.ElementsAs(ctx, &exceptions, false)...)
		for _, e := range exceptions {
			exc := launchExceptionBody{
				Action: e.Action.ValueString(),
				Name:   e.Name.ValueString(),
			}
			if !e.ProtocolSchemes.IsNull() && !e.ProtocolSchemes.IsUnknown() {
				diags.Append(e.ProtocolSchemes.ElementsAs(ctx, &exc.ProtocolSchemes, false)...)
			}
			b.Exceptions = append(b.Exceptions, exc)
		}
	}
	return b
}

func launchingExternalApplicationsToState(ctx context.Context, sent, got *launchingExternalApplicationsBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	exceptionBodies := b.Exceptions
	if exceptionBodies == nil && sent != nil {
		exceptionBodies = sent.Exceptions
	}

	excTypes := gen.ExceptionsValue{}.AttributeTypes(ctx)
	excElem := gen.ExceptionsValue{}.Type(ctx)
	exceptions := types.ListNull(excElem)
	if exceptionBodies != nil {
		elems := make([]attr.Value, 0, len(exceptionBodies))
		for _, e := range exceptionBodies {
			ov, d := gen.NewExceptionsValue(excTypes, map[string]attr.Value{
				"action":           types.StringValue(e.Action),
				"name":             types.StringValue(e.Name),
				"protocol_schemes": stringsToState(e.ProtocolSchemes, diags),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(excElem, elems)
		diags.Append(d...)
		exceptions = lv
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"action":     types.StringValue(b.Action),
		"exceptions": exceptions,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------- trusted_certificate_authorities

type certificatePlan struct {
	Content types.String `tfsdk:"content"`
	Name    types.String `tfsdk:"name"`
}

type certificateBody struct {
	Content string `json:"content"`
	Name    string `json:"name"`
}

type trustedCertificateAuthoritiesPlan struct {
	AdditionalCertificates types.List   `tfsdk:"additional_certificates"`
	Mode                   types.String `tfsdk:"mode"`
}

type trustedCertificateAuthoritiesBody struct {
	AdditionalCertificates []certificateBody `json:"additionalCertificates,omitempty"`
	Mode                   *string           `json:"mode,omitempty"`
}

func trustedCertificateAuthoritiesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *trustedCertificateAuthoritiesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p trustedCertificateAuthoritiesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &trustedCertificateAuthoritiesBody{}
	if !p.Mode.IsNull() && !p.Mode.IsUnknown() {
		v := p.Mode.ValueString()
		b.Mode = &v
	}
	if !p.AdditionalCertificates.IsNull() && !p.AdditionalCertificates.IsUnknown() {
		var certs []certificatePlan
		diags.Append(p.AdditionalCertificates.ElementsAs(ctx, &certs, false)...)
		for _, c := range certs {
			b.AdditionalCertificates = append(b.AdditionalCertificates, certificateBody{
				Content: c.Content.ValueString(),
				Name:    c.Name.ValueString(),
			})
		}
	}
	return b
}

func trustedCertificateAuthoritiesToState(ctx context.Context, sent, got *trustedCertificateAuthoritiesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	b := got
	if b == nil {
		b = sent
	}
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	certBodies := b.AdditionalCertificates
	if certBodies == nil && sent != nil {
		certBodies = sent.AdditionalCertificates
	}
	mode := b.Mode
	if mode == nil && sent != nil {
		mode = sent.Mode
	}

	certTypes := gen.AdditionalCertificatesValue{}.AttributeTypes(ctx)
	certElem := gen.AdditionalCertificatesValue{}.Type(ctx)
	certificates := types.ListNull(certElem)
	if certBodies != nil {
		elems := make([]attr.Value, 0, len(certBodies))
		for _, c := range certBodies {
			ov, d := gen.NewAdditionalCertificatesValue(certTypes, map[string]attr.Value{
				"content": types.StringValue(c.Content),
				"name":    types.StringValue(c.Name),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(certElem, elems)
		diags.Append(d...)
		certificates = lv
	}

	modeValue := types.StringNull()
	if mode != nil {
		modeValue = types.StringValue(*mode)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"additional_certificates": certificates,
		"mode":                    modeValue,
	})
	diags.Append(d...)
	return v
}
