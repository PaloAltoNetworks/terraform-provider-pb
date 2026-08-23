// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_device_group"
)

// The posture checks that nest further: object lists, and objects of objects.
// Same conventions as device_group_attributes.go.
//
// Several leaf names repeat across checks with different shapes — macOS and win
// under both fileExistence and runningProcesses, systems under both
// deviceManagement and mobileDeviceManagement, versions under all three
// osVersion families. Codegen gives each its own Go type (MacOsValue vs
// MacOs__Value, VersionsValue vs Versions_Value vs Versions__Value) while the
// Terraform attribute name stays clean; the mapping is spelled out at each use
// so a wrong pairing is visible rather than inferred.

// -------------------------------------------------------------- browser_brand

type browserBrandPlan struct {
	Brands  types.List `tfsdk:"brands"`
	Enabled types.Bool `tfsdk:"enabled"`
	Negate  types.Bool `tfsdk:"negate"`
}

type brandPlan struct {
	Brand      types.String `tfsdk:"brand"`
	MinVersion types.String `tfsdk:"min_version"`
}

type brandBody struct {
	Brand      string  `json:"brand"`
	MinVersion *string `json:"minVersion,omitempty"`
}

type browserBrandBody struct {
	Brands  []brandBody `json:"brands,omitempty"`
	Enabled bool        `json:"enabled"`
	Negate  *bool       `json:"negate,omitempty"`
}

func browserBrandToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *browserBrandBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p browserBrandPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &browserBrandBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.Brands.IsNull() && !p.Brands.IsUnknown() {
		var brands []brandPlan
		diags.Append(p.Brands.ElementsAs(ctx, &brands, false)...)
		for _, br := range brands {
			e := brandBody{Brand: br.Brand.ValueString()}
			if !br.MinVersion.IsNull() && !br.MinVersion.IsUnknown() {
				v := br.MinVersion.ValueString()
				e.MinVersion = &v
			}
			b.Brands = append(b.Brands, e)
		}
	}
	return b
}

func browserBrandToState(ctx context.Context, b *browserBrandBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	brandTypes := gen.BrandsValue{}.AttributeTypes(ctx)
	brandElem := gen.BrandsValue{}.Type(ctx)
	brands := types.ListNull(brandElem)
	if b.Brands != nil {
		elems := make([]attr.Value, 0, len(b.Brands))
		for _, br := range b.Brands {
			minVersion := types.StringNull()
			if br.MinVersion != nil {
				minVersion = types.StringValue(*br.MinVersion)
			}
			ov, d := gen.NewBrandsValue(brandTypes, map[string]attr.Value{
				"brand":       types.StringValue(br.Brand),
				"min_version": minVersion,
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(brandElem, elems)
		diags.Append(d...)
		brands = lv
	}

	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"brands":  brands,
		"enabled": types.BoolValue(b.Enabled),
		"negate":  negate,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------- client_certificate

type clientCertificatePlan struct {
	Enabled            types.Bool `tfsdk:"enabled"`
	IssuerCertificates types.List `tfsdk:"issuer_certificates"`
	Negate             types.Bool `tfsdk:"negate"`
}

type issuerCertificatePlan struct {
	Dn           basetypes.ObjectValue `tfsdk:"dn"`
	Raw          types.String          `tfsdk:"raw"`
	SerialNumber types.String          `tfsdk:"serial_number"`
}

type dnPlan struct {
	Cn types.String `tfsdk:"cn"`
	L  types.String `tfsdk:"l"`
	O  types.String `tfsdk:"o"`
	Ou types.String `tfsdk:"ou"`
}

type dnBody struct {
	Cn *string `json:"CN,omitempty"`
	L  *string `json:"L,omitempty"`
	O  *string `json:"O,omitempty"`
	Ou *string `json:"OU,omitempty"`
}

type issuerCertificateBody struct {
	Dn           dnBody `json:"DN"`
	Raw          string `json:"raw"`
	SerialNumber string `json:"serialNumber"`
}

type clientCertificateBody struct {
	Enabled            bool                    `json:"enabled"`
	IssuerCertificates []issuerCertificateBody `json:"issuerCertificates,omitempty"`
	Negate             *bool                   `json:"negate,omitempty"`
}

func clientCertificateToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *clientCertificateBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p clientCertificatePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &clientCertificateBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.IssuerCertificates.IsNull() && !p.IssuerCertificates.IsUnknown() {
		var certs []issuerCertificatePlan
		diags.Append(p.IssuerCertificates.ElementsAs(ctx, &certs, false)...)
		for _, c := range certs {
			e := issuerCertificateBody{
				Raw:          c.Raw.ValueString(),
				SerialNumber: c.SerialNumber.ValueString(),
			}
			if !c.Dn.IsNull() && !c.Dn.IsUnknown() {
				var dn dnPlan
				diags.Append(c.Dn.As(ctx, &dn, basetypes.ObjectAsOptions{})...)
				if !dn.Cn.IsNull() && !dn.Cn.IsUnknown() {
					v := dn.Cn.ValueString()
					e.Dn.Cn = &v
				}
				if !dn.L.IsNull() && !dn.L.IsUnknown() {
					v := dn.L.ValueString()
					e.Dn.L = &v
				}
				if !dn.O.IsNull() && !dn.O.IsUnknown() {
					v := dn.O.ValueString()
					e.Dn.O = &v
				}
				if !dn.Ou.IsNull() && !dn.Ou.IsUnknown() {
					v := dn.Ou.ValueString()
					e.Dn.Ou = &v
				}
			}
			b.IssuerCertificates = append(b.IssuerCertificates, e)
		}
	}
	return b
}

func clientCertificateToState(ctx context.Context, b *clientCertificateBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	dnTypes := gen.DnValue{}.AttributeTypes(ctx)
	certTypes := gen.IssuerCertificatesValue{}.AttributeTypes(ctx)
	certElem := gen.IssuerCertificatesValue{}.Type(ctx)

	certs := types.ListNull(certElem)
	if b.IssuerCertificates != nil {
		elems := make([]attr.Value, 0, len(b.IssuerCertificates))
		for _, c := range b.IssuerCertificates {
			cn := types.StringNull()
			if c.Dn.Cn != nil {
				cn = types.StringValue(*c.Dn.Cn)
			}
			l := types.StringNull()
			if c.Dn.L != nil {
				l = types.StringValue(*c.Dn.L)
			}
			o := types.StringNull()
			if c.Dn.O != nil {
				o = types.StringValue(*c.Dn.O)
			}
			ou := types.StringNull()
			if c.Dn.Ou != nil {
				ou = types.StringValue(*c.Dn.Ou)
			}
			dn, d := types.ObjectValue(dnTypes, map[string]attr.Value{
				"cn": cn, "l": l, "o": o, "ou": ou,
			})
			diags.Append(d...)

			ov, d := gen.NewIssuerCertificatesValue(certTypes, map[string]attr.Value{
				"dn":            dn,
				"raw":           types.StringValue(c.Raw),
				"serial_number": types.StringValue(c.SerialNumber),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(certElem, elems)
		diags.Append(d...)
		certs = lv
	}

	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled":             types.BoolValue(b.Enabled),
		"issuer_certificates": certs,
		"negate":              negate,
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- cs_zta_score

type csZtaScorePlan struct {
	BasicScore      types.String          `tfsdk:"basic_score"`
	BreakdownScores basetypes.ObjectValue `tfsdk:"breakdown_scores"`
	CustomerIds     types.List            `tfsdk:"customer_ids"`
	Enabled         types.Bool            `tfsdk:"enabled"`
	Negate          types.Bool            `tfsdk:"negate"`
	OverallScore    basetypes.ObjectValue `tfsdk:"overall_score"`
}

type scoreRangePlan struct {
	Max types.Int64 `tfsdk:"max"`
	Min types.Int64 `tfsdk:"min"`
}

type scoreRangeBody struct {
	Max int64 `json:"max"`
	Min int64 `json:"min"`
}

type breakdownScoresPlan struct {
	OsScore     basetypes.ObjectValue `tfsdk:"os_score"`
	SensorScore basetypes.ObjectValue `tfsdk:"sensor_score"`
}

type breakdownScoresBody struct {
	OsScore     scoreRangeBody `json:"osScore"`
	SensorScore scoreRangeBody `json:"sensorScore"`
}

type csZtaScoreBody struct {
	BasicScore      *string              `json:"basicScore,omitempty"`
	BreakdownScores *breakdownScoresBody `json:"breakdownScores,omitempty"`
	CustomerIds     []string             `json:"customerIds,omitempty"`
	Enabled         bool                 `json:"enabled"`
	Negate          *bool                `json:"negate,omitempty"`
	OverallScore    *scoreRangeBody      `json:"overallScore,omitempty"`
}

func scoreRangeToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *scoreRangeBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p scoreRangePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &scoreRangeBody{Max: p.Max.ValueInt64(), Min: p.Min.ValueInt64()}
}

func scoreRangeToState(b *scoreRangeBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"max": types.Int64Value(b.Max),
		"min": types.Int64Value(b.Min),
	})
	diags.Append(d...)
	return v
}

func csZtaScoreToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *csZtaScoreBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p csZtaScorePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &csZtaScoreBody{Enabled: p.Enabled.ValueBool()}
	if !p.BasicScore.IsNull() && !p.BasicScore.IsUnknown() {
		v := p.BasicScore.ValueString()
		b.BasicScore = &v
	}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.CustomerIds.IsNull() && !p.CustomerIds.IsUnknown() {
		diags.Append(p.CustomerIds.ElementsAs(ctx, &b.CustomerIds, false)...)
	}
	b.OverallScore = scoreRangeToBody(ctx, p.OverallScore, diags)
	if !p.BreakdownScores.IsNull() && !p.BreakdownScores.IsUnknown() {
		var bs breakdownScoresPlan
		diags.Append(p.BreakdownScores.As(ctx, &bs, basetypes.ObjectAsOptions{})...)
		body := &breakdownScoresBody{}
		if os := scoreRangeToBody(ctx, bs.OsScore, diags); os != nil {
			body.OsScore = *os
		}
		if sensor := scoreRangeToBody(ctx, bs.SensorScore, diags); sensor != nil {
			body.SensorScore = *sensor
		}
		b.BreakdownScores = body
	}
	return b
}

func csZtaScoreToState(ctx context.Context, b *csZtaScoreBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	breakdownTypes := gen.BreakdownScoresValue{}.AttributeTypes(ctx)
	breakdown := types.ObjectNull(breakdownTypes)
	if b.BreakdownScores != nil {
		osScore := b.BreakdownScores.OsScore
		sensorScore := b.BreakdownScores.SensorScore
		bv, d := types.ObjectValue(breakdownTypes, map[string]attr.Value{
			"os_score":     scoreRangeToState(&osScore, gen.OsScoreValue{}.AttributeTypes(ctx), diags),
			"sensor_score": scoreRangeToState(&sensorScore, gen.SensorScoreValue{}.AttributeTypes(ctx), diags),
		})
		diags.Append(d...)
		breakdown = bv
	}

	basicScore := types.StringNull()
	if b.BasicScore != nil {
		basicScore = types.StringValue(*b.BasicScore)
	}
	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"basic_score":      basicScore,
		"breakdown_scores": breakdown,
		"customer_ids":     stringsToState(b.CustomerIds, diags),
		"enabled":          types.BoolValue(b.Enabled),
		"negate":           negate,
		"overall_score":    scoreRangeToState(b.OverallScore, gen.OverallScoreValue{}.AttributeTypes(ctx), diags),
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------- device_management

type deviceManagementPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	Negate  types.Bool `tfsdk:"negate"`
	Systems types.List `tfsdk:"systems"`
}

type managementSystemPlan struct {
	Domains types.List   `tfsdk:"domains"`
	Name    types.String `tfsdk:"name"`
}

type managementSystemBody struct {
	Domains []string `json:"domains,omitempty"`
	Name    string   `json:"name"`
}

type deviceManagementBody struct {
	Enabled bool                   `json:"enabled"`
	Negate  *bool                  `json:"negate,omitempty"`
	Systems []managementSystemBody `json:"systems,omitempty"`
}

func deviceManagementToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *deviceManagementBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p deviceManagementPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &deviceManagementBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.Systems.IsNull() && !p.Systems.IsUnknown() {
		var systems []managementSystemPlan
		diags.Append(p.Systems.ElementsAs(ctx, &systems, false)...)
		for _, s := range systems {
			e := managementSystemBody{Name: s.Name.ValueString()}
			if !s.Domains.IsNull() && !s.Domains.IsUnknown() {
				diags.Append(s.Domains.ElementsAs(ctx, &e.Domains, false)...)
			}
			b.Systems = append(b.Systems, e)
		}
	}
	return b
}

func deviceManagementToState(ctx context.Context, b *deviceManagementBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	// deviceManagement.systems -> SystemsValue {domains, name}.
	systemTypes := gen.SystemsValue{}.AttributeTypes(ctx)
	systemElem := gen.SystemsValue{}.Type(ctx)
	systems := types.ListNull(systemElem)
	if b.Systems != nil {
		elems := make([]attr.Value, 0, len(b.Systems))
		for _, s := range b.Systems {
			ov, d := gen.NewSystemsValue(systemTypes, map[string]attr.Value{
				"domains": stringsToState(s.Domains, diags),
				"name":    types.StringValue(s.Name),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(systemElem, elems)
		diags.Append(d...)
		systems = lv
	}

	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"negate":  negate,
		"systems": systems,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------- mobile_device_management

type mobileDeviceManagementPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	Systems types.List `tfsdk:"systems"`
}

type mobileSystemPlan struct {
	ConfigurationValue types.String `tfsdk:"configuration_value"`
	Name               types.String `tfsdk:"name"`
}

type mobileSystemBody struct {
	ConfigurationValue *string `json:"configurationValue,omitempty"`
	Name               string  `json:"name"`
}

type mobileDeviceManagementBody struct {
	Enabled bool               `json:"enabled"`
	Systems []mobileSystemBody `json:"systems,omitempty"`
}

func mobileDeviceManagementToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *mobileDeviceManagementBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p mobileDeviceManagementPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &mobileDeviceManagementBody{Enabled: p.Enabled.ValueBool()}
	if !p.Systems.IsNull() && !p.Systems.IsUnknown() {
		var systems []mobileSystemPlan
		diags.Append(p.Systems.ElementsAs(ctx, &systems, false)...)
		for _, s := range systems {
			e := mobileSystemBody{Name: s.Name.ValueString()}
			if !s.ConfigurationValue.IsNull() && !s.ConfigurationValue.IsUnknown() {
				v := s.ConfigurationValue.ValueString()
				e.ConfigurationValue = &v
			}
			b.Systems = append(b.Systems, e)
		}
	}
	return b
}

func mobileDeviceManagementToState(ctx context.Context, b *mobileDeviceManagementBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	// mobileDeviceManagement.systems -> Systems_Value {configuration_value, name}.
	systemTypes := gen.Systems_Value{}.AttributeTypes(ctx)
	systemElem := gen.Systems_Value{}.Type(ctx)
	systems := types.ListNull(systemElem)
	if b.Systems != nil {
		elems := make([]attr.Value, 0, len(b.Systems))
		for _, s := range b.Systems {
			configurationValue := types.StringNull()
			if s.ConfigurationValue != nil {
				configurationValue = types.StringValue(*s.ConfigurationValue)
			}
			ov, d := gen.NewSystems_Value(systemTypes, map[string]attr.Value{
				"configuration_value": configurationValue,
				"name":                types.StringValue(s.Name),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(systemElem, elems)
		diags.Append(d...)
		systems = lv
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"systems": systems,
	})
	diags.Append(d...)
	return v
}

// --------------------------------------------------------- device_manufacturer

type deviceManufacturerPlan struct {
	Enabled         types.Bool `tfsdk:"enabled"`
	Negate          types.Bool `tfsdk:"negate"`
	SelectedVendors types.List `tfsdk:"selected_vendors"`
}

type selectedVendorPlan struct {
	Manufacturer types.String `tfsdk:"manufacturer"`
	Models       types.List   `tfsdk:"models"`
}

type selectedVendorBody struct {
	Manufacturer string   `json:"manufacturer"`
	Models       []string `json:"models,omitempty"`
}

type deviceManufacturerBody struct {
	Enabled         bool                 `json:"enabled"`
	Negate          *bool                `json:"negate,omitempty"`
	SelectedVendors []selectedVendorBody `json:"selectedVendors,omitempty"`
}

func deviceManufacturerToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *deviceManufacturerBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p deviceManufacturerPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &deviceManufacturerBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.SelectedVendors.IsNull() && !p.SelectedVendors.IsUnknown() {
		var vendors []selectedVendorPlan
		diags.Append(p.SelectedVendors.ElementsAs(ctx, &vendors, false)...)
		for _, vend := range vendors {
			e := selectedVendorBody{Manufacturer: vend.Manufacturer.ValueString()}
			if !vend.Models.IsNull() && !vend.Models.IsUnknown() {
				diags.Append(vend.Models.ElementsAs(ctx, &e.Models, false)...)
			}
			b.SelectedVendors = append(b.SelectedVendors, e)
		}
	}
	return b
}

func deviceManufacturerToState(ctx context.Context, b *deviceManufacturerBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	vendorTypes := gen.SelectedVendorsValue{}.AttributeTypes(ctx)
	vendorElem := gen.SelectedVendorsValue{}.Type(ctx)
	vendors := types.ListNull(vendorElem)
	if b.SelectedVendors != nil {
		elems := make([]attr.Value, 0, len(b.SelectedVendors))
		for _, vend := range b.SelectedVendors {
			ov, d := gen.NewSelectedVendorsValue(vendorTypes, map[string]attr.Value{
				"manufacturer": types.StringValue(vend.Manufacturer),
				"models":       stringsToState(vend.Models, diags),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(vendorElem, elems)
		diags.Append(d...)
		vendors = lv
	}

	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled":          types.BoolValue(b.Enabled),
		"negate":           negate,
		"selected_vendors": vendors,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- file_existence

type fileExistencePlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	MacOs   types.List `tfsdk:"mac_os"`
	Negate  types.Bool `tfsdk:"negate"`
	Win     types.List `tfsdk:"win"`
}

type macFilePlan struct {
	Path           types.String `tfsdk:"path"`
	TeamIdentifier types.String `tfsdk:"team_identifier"`
}

type macFileBody struct {
	Path           string  `json:"path"`
	TeamIdentifier *string `json:"teamIdentifier,omitempty"`
}

type winFilePlan struct {
	CertificateThumbprint types.String `tfsdk:"certificate_thumbprint"`
	Path                  types.String `tfsdk:"path"`
}

type winFileBody struct {
	CertificateThumbprint *string `json:"certificateThumbprint,omitempty"`
	Path                  string  `json:"path"`
}

type fileExistenceBody struct {
	Enabled bool          `json:"enabled"`
	MacOs   []macFileBody `json:"macOS,omitempty"`
	Negate  *bool         `json:"negate,omitempty"`
	Win     []winFileBody `json:"win,omitempty"`
}

func fileExistenceToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *fileExistenceBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p fileExistencePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &fileExistenceBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.MacOs.IsNull() && !p.MacOs.IsUnknown() {
		var files []macFilePlan
		diags.Append(p.MacOs.ElementsAs(ctx, &files, false)...)
		for _, f := range files {
			e := macFileBody{Path: f.Path.ValueString()}
			if !f.TeamIdentifier.IsNull() && !f.TeamIdentifier.IsUnknown() {
				v := f.TeamIdentifier.ValueString()
				e.TeamIdentifier = &v
			}
			b.MacOs = append(b.MacOs, e)
		}
	}
	if !p.Win.IsNull() && !p.Win.IsUnknown() {
		var files []winFilePlan
		diags.Append(p.Win.ElementsAs(ctx, &files, false)...)
		for _, f := range files {
			e := winFileBody{Path: f.Path.ValueString()}
			if !f.CertificateThumbprint.IsNull() && !f.CertificateThumbprint.IsUnknown() {
				v := f.CertificateThumbprint.ValueString()
				e.CertificateThumbprint = &v
			}
			b.Win = append(b.Win, e)
		}
	}
	return b
}

func fileExistenceToState(ctx context.Context, b *fileExistenceBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	// fileExistence.macOS -> MacOsValue {path, team_identifier}.
	macTypes := gen.MacOsValue{}.AttributeTypes(ctx)
	macElem := gen.MacOsValue{}.Type(ctx)
	macOs := types.ListNull(macElem)
	if b.MacOs != nil {
		elems := make([]attr.Value, 0, len(b.MacOs))
		for _, f := range b.MacOs {
			teamIdentifier := types.StringNull()
			if f.TeamIdentifier != nil {
				teamIdentifier = types.StringValue(*f.TeamIdentifier)
			}
			ov, d := gen.NewMacOsValue(macTypes, map[string]attr.Value{
				"path":            types.StringValue(f.Path),
				"team_identifier": teamIdentifier,
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(macElem, elems)
		diags.Append(d...)
		macOs = lv
	}

	// fileExistence.win -> WinValue {certificate_thumbprint, path}.
	winTypes := gen.WinValue{}.AttributeTypes(ctx)
	winElem := gen.WinValue{}.Type(ctx)
	win := types.ListNull(winElem)
	if b.Win != nil {
		elems := make([]attr.Value, 0, len(b.Win))
		for _, f := range b.Win {
			thumbprint := types.StringNull()
			if f.CertificateThumbprint != nil {
				thumbprint = types.StringValue(*f.CertificateThumbprint)
			}
			ov, d := gen.NewWinValue(winTypes, map[string]attr.Value{
				"certificate_thumbprint": thumbprint,
				"path":                   types.StringValue(f.Path),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(winElem, elems)
		diags.Append(d...)
		win = lv
	}

	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"mac_os":  macOs,
		"negate":  negate,
		"win":     win,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------- running_processes

type runningProcessesPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	MacOs   types.List `tfsdk:"mac_os"`
	Negate  types.Bool `tfsdk:"negate"`
	Win     types.List `tfsdk:"win"`
}

type macProcessPlan struct {
	Name           types.String `tfsdk:"name"`
	TeamIdentifier types.String `tfsdk:"team_identifier"`
}

type macProcessBody struct {
	Name           string  `json:"name"`
	TeamIdentifier *string `json:"teamIdentifier,omitempty"`
}

type winProcessPlan struct {
	CertificateThumbprint types.String `tfsdk:"certificate_thumbprint"`
	Name                  types.String `tfsdk:"name"`
}

type winProcessBody struct {
	CertificateThumbprint *string `json:"certificateThumbprint,omitempty"`
	Name                  string  `json:"name"`
}

type runningProcessesBody struct {
	Enabled bool             `json:"enabled"`
	MacOs   []macProcessBody `json:"macOS,omitempty"`
	Negate  *bool            `json:"negate,omitempty"`
	Win     []winProcessBody `json:"win,omitempty"`
}

func runningProcessesToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *runningProcessesBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p runningProcessesPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &runningProcessesBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.MacOs.IsNull() && !p.MacOs.IsUnknown() {
		var procs []macProcessPlan
		diags.Append(p.MacOs.ElementsAs(ctx, &procs, false)...)
		for _, proc := range procs {
			e := macProcessBody{Name: proc.Name.ValueString()}
			if !proc.TeamIdentifier.IsNull() && !proc.TeamIdentifier.IsUnknown() {
				v := proc.TeamIdentifier.ValueString()
				e.TeamIdentifier = &v
			}
			b.MacOs = append(b.MacOs, e)
		}
	}
	if !p.Win.IsNull() && !p.Win.IsUnknown() {
		var procs []winProcessPlan
		diags.Append(p.Win.ElementsAs(ctx, &procs, false)...)
		for _, proc := range procs {
			e := winProcessBody{Name: proc.Name.ValueString()}
			if !proc.CertificateThumbprint.IsNull() && !proc.CertificateThumbprint.IsUnknown() {
				v := proc.CertificateThumbprint.ValueString()
				e.CertificateThumbprint = &v
			}
			b.Win = append(b.Win, e)
		}
	}
	return b
}

func runningProcessesToState(ctx context.Context, b *runningProcessesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	// runningProcesses.macOS -> MacOs__Value {name, team_identifier}.
	macTypes := gen.MacOs__Value{}.AttributeTypes(ctx)
	macElem := gen.MacOs__Value{}.Type(ctx)
	macOs := types.ListNull(macElem)
	if b.MacOs != nil {
		elems := make([]attr.Value, 0, len(b.MacOs))
		for _, proc := range b.MacOs {
			teamIdentifier := types.StringNull()
			if proc.TeamIdentifier != nil {
				teamIdentifier = types.StringValue(*proc.TeamIdentifier)
			}
			ov, d := gen.NewMacOs__Value(macTypes, map[string]attr.Value{
				"name":            types.StringValue(proc.Name),
				"team_identifier": teamIdentifier,
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(macElem, elems)
		diags.Append(d...)
		macOs = lv
	}

	// runningProcesses.win -> Win_Value {certificate_thumbprint, name}.
	winTypes := gen.Win_Value{}.AttributeTypes(ctx)
	winElem := gen.Win_Value{}.Type(ctx)
	win := types.ListNull(winElem)
	if b.Win != nil {
		elems := make([]attr.Value, 0, len(b.Win))
		for _, proc := range b.Win {
			thumbprint := types.StringNull()
			if proc.CertificateThumbprint != nil {
				thumbprint = types.StringValue(*proc.CertificateThumbprint)
			}
			ov, d := gen.NewWin_Value(winTypes, map[string]attr.Value{
				"certificate_thumbprint": thumbprint,
				"name":                   types.StringValue(proc.Name),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(winElem, elems)
		diags.Append(d...)
		win = lv
	}

	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"mac_os":  macOs,
		"negate":  negate,
		"win":     win,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------- mobile_os_version

type mobileOsVersionPlan struct {
	Android basetypes.ObjectValue `tfsdk:"android"`
	Enabled types.Bool            `tfsdk:"enabled"`
	Ios     basetypes.ObjectValue `tfsdk:"ios"`
}

type mobileFamilyPlan struct {
	Any types.Bool `tfsdk:"any"`
	Os  types.List `tfsdk:"os"`
}

type mobileOsPlan struct {
	Enabled          types.Bool   `tfsdk:"enabled"`
	Latest           types.Bool   `tfsdk:"latest"`
	MinSecurityPatch types.String `tfsdk:"min_security_patch"`
	Version          types.String `tfsdk:"version"`
}

type mobileOsBody struct {
	Enabled          bool    `json:"enabled"`
	Latest           *bool   `json:"latest,omitempty"`
	MinSecurityPatch *string `json:"minSecurityPatch,omitempty"`
	Version          string  `json:"version"`
}

type mobileFamilyBody struct {
	Any bool           `json:"any"`
	Os  []mobileOsBody `json:"os"`
}

type mobileOsVersionBody struct {
	Android *mobileFamilyBody `json:"android,omitempty"`
	Enabled bool              `json:"enabled"`
	Ios     *mobileFamilyBody `json:"ios,omitempty"`
}

func mobileFamilyToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *mobileFamilyBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p mobileFamilyPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &mobileFamilyBody{Any: p.Any.ValueBool()}
	if !p.Os.IsNull() && !p.Os.IsUnknown() {
		var entries []mobileOsPlan
		diags.Append(p.Os.ElementsAs(ctx, &entries, false)...)
		for _, e := range entries {
			item := mobileOsBody{
				Enabled: e.Enabled.ValueBool(),
				Version: e.Version.ValueString(),
			}
			if !e.Latest.IsNull() && !e.Latest.IsUnknown() {
				v := e.Latest.ValueBool()
				item.Latest = &v
			}
			if !e.MinSecurityPatch.IsNull() && !e.MinSecurityPatch.IsUnknown() {
				v := e.MinSecurityPatch.ValueString()
				item.MinSecurityPatch = &v
			}
			b.Os = append(b.Os, item)
		}
	}
	return b
}

func mobileOsVersionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *mobileOsVersionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p mobileOsVersionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	return &mobileOsVersionBody{
		Android: mobileFamilyToBody(ctx, p.Android, diags),
		Enabled: p.Enabled.ValueBool(),
		Ios:     mobileFamilyToBody(ctx, p.Ios, diags),
	}
}

// mobileFamilyToState builds one of android/ios. They hold the same shape but
// codegen gives each its own element type — OsValue for android, Os_Value for
// ios — so the caller passes the pair it needs.
func mobileFamilyToState(b *mobileFamilyBody, attrTypes map[string]attr.Type, osTypes map[string]attr.Type, osElem attr.Type, newOs func(map[string]attr.Type, map[string]attr.Value) (attr.Value, diag.Diagnostics), diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	osList := types.ListNull(osElem)
	if b.Os != nil {
		elems := make([]attr.Value, 0, len(b.Os))
		for _, e := range b.Os {
			latest := types.BoolNull()
			if e.Latest != nil {
				latest = types.BoolValue(*e.Latest)
			}
			minSecurityPatch := types.StringNull()
			if e.MinSecurityPatch != nil {
				minSecurityPatch = types.StringValue(*e.MinSecurityPatch)
			}
			ov, d := newOs(osTypes, map[string]attr.Value{
				"enabled":            types.BoolValue(e.Enabled),
				"latest":             latest,
				"min_security_patch": minSecurityPatch,
				"version":            types.StringValue(e.Version),
			})
			diags.Append(d...)
			elems = append(elems, ov)
		}
		lv, d := types.ListValue(osElem, elems)
		diags.Append(d...)
		osList = lv
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"any": types.BoolValue(b.Any),
		"os":  osList,
	})
	diags.Append(d...)
	return v
}

func mobileOsVersionToState(ctx context.Context, b *mobileOsVersionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	android := mobileFamilyToState(b.Android, gen.AndroidValue{}.AttributeTypes(ctx),
		gen.OsValue{}.AttributeTypes(ctx), gen.OsValue{}.Type(ctx),
		func(t map[string]attr.Type, v map[string]attr.Value) (attr.Value, diag.Diagnostics) {
			return gen.NewOsValue(t, v)
		}, diags)

	ios := mobileFamilyToState(b.Ios, gen.IosValue{}.AttributeTypes(ctx),
		gen.Os_Value{}.AttributeTypes(ctx), gen.Os_Value{}.Type(ctx),
		func(t map[string]attr.Type, v map[string]attr.Value) (attr.Value, diag.Diagnostics) {
			return gen.NewOs_Value(t, v)
		}, diags)

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"android": android,
		"enabled": types.BoolValue(b.Enabled),
		"ios":     ios,
	})
	diags.Append(d...)
	return v
}

// ----------------------------------------------------------------- os_version

type osVersionPlan struct {
	Enabled types.Bool            `tfsdk:"enabled"`
	Linux   basetypes.ObjectValue `tfsdk:"linux"`
	MacOs   basetypes.ObjectValue `tfsdk:"mac_os"`
	Negate  types.Bool            `tfsdk:"negate"`
	Windows basetypes.ObjectValue `tfsdk:"windows"`
}

type linuxPlan struct {
	Any      types.Bool `tfsdk:"any"`
	Versions types.List `tfsdk:"versions"`
}

type linuxVersionPlan struct {
	Distro     types.String `tfsdk:"distro"`
	Enabled    types.Bool   `tfsdk:"enabled"`
	MinVersion types.String `tfsdk:"min_version"`
}

type linuxVersionBody struct {
	Distro     *string `json:"distro,omitempty"`
	Enabled    bool    `json:"enabled"`
	MinVersion *string `json:"minVersion,omitempty"`
}

type macVersionPlan struct {
	Enabled         types.Bool   `tfsdk:"enabled"`
	Major           types.String `tfsdk:"major"`
	MinMinorVersion types.String `tfsdk:"min_minor_version"`
}

type macVersionBody struct {
	Enabled         bool    `json:"enabled"`
	Major           string  `json:"major"`
	MinMinorVersion *string `json:"minMinorVersion,omitempty"`
}

type windowsVersionPlan struct {
	Editions       types.List   `tfsdk:"editions"`
	Enabled        types.Bool   `tfsdk:"enabled"`
	Major          types.String `tfsdk:"major"`
	MinBuildNumber types.String `tfsdk:"min_build_number"`
}

type windowsVersionBody struct {
	Editions       []string `json:"editions,omitempty"`
	Enabled        bool     `json:"enabled"`
	Major          string   `json:"major"`
	MinBuildNumber *string  `json:"minBuildNumber,omitempty"`
}

type linuxBody struct {
	Any      *bool              `json:"any,omitempty"`
	Versions []linuxVersionBody `json:"versions,omitempty"`
}

type macFamilyBody struct {
	Any      *bool            `json:"any,omitempty"`
	Versions []macVersionBody `json:"versions,omitempty"`
}

type windowsBody struct {
	Any      *bool                `json:"any,omitempty"`
	Versions []windowsVersionBody `json:"versions,omitempty"`
}

type osVersionBody struct {
	Enabled bool           `json:"enabled"`
	Linux   *linuxBody     `json:"linux,omitempty"`
	MacOs   *macFamilyBody `json:"macOS,omitempty"`
	Negate  *bool          `json:"negate,omitempty"`
	Windows *windowsBody   `json:"windows,omitempty"`
}

func osVersionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *osVersionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p osVersionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &osVersionBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}

	if !p.Linux.IsNull() && !p.Linux.IsUnknown() {
		var lp linuxPlan
		diags.Append(p.Linux.As(ctx, &lp, basetypes.ObjectAsOptions{})...)
		body := &linuxBody{}
		if !lp.Any.IsNull() && !lp.Any.IsUnknown() {
			v := lp.Any.ValueBool()
			body.Any = &v
		}
		if !lp.Versions.IsNull() && !lp.Versions.IsUnknown() {
			var versions []linuxVersionPlan
			diags.Append(lp.Versions.ElementsAs(ctx, &versions, false)...)
			for _, ver := range versions {
				e := linuxVersionBody{Enabled: ver.Enabled.ValueBool()}
				if !ver.Distro.IsNull() && !ver.Distro.IsUnknown() {
					v := ver.Distro.ValueString()
					e.Distro = &v
				}
				if !ver.MinVersion.IsNull() && !ver.MinVersion.IsUnknown() {
					v := ver.MinVersion.ValueString()
					e.MinVersion = &v
				}
				body.Versions = append(body.Versions, e)
			}
		}
		b.Linux = body
	}

	if !p.MacOs.IsNull() && !p.MacOs.IsUnknown() {
		var mp linuxPlan // same {any, versions} field names
		diags.Append(p.MacOs.As(ctx, &mp, basetypes.ObjectAsOptions{})...)
		body := &macFamilyBody{}
		if !mp.Any.IsNull() && !mp.Any.IsUnknown() {
			v := mp.Any.ValueBool()
			body.Any = &v
		}
		if !mp.Versions.IsNull() && !mp.Versions.IsUnknown() {
			var versions []macVersionPlan
			diags.Append(mp.Versions.ElementsAs(ctx, &versions, false)...)
			for _, ver := range versions {
				e := macVersionBody{
					Enabled: ver.Enabled.ValueBool(),
					Major:   ver.Major.ValueString(),
				}
				if !ver.MinMinorVersion.IsNull() && !ver.MinMinorVersion.IsUnknown() {
					v := ver.MinMinorVersion.ValueString()
					e.MinMinorVersion = &v
				}
				body.Versions = append(body.Versions, e)
			}
		}
		b.MacOs = body
	}

	if !p.Windows.IsNull() && !p.Windows.IsUnknown() {
		var wp linuxPlan // same {any, versions} field names
		diags.Append(p.Windows.As(ctx, &wp, basetypes.ObjectAsOptions{})...)
		body := &windowsBody{}
		if !wp.Any.IsNull() && !wp.Any.IsUnknown() {
			v := wp.Any.ValueBool()
			body.Any = &v
		}
		if !wp.Versions.IsNull() && !wp.Versions.IsUnknown() {
			var versions []windowsVersionPlan
			diags.Append(wp.Versions.ElementsAs(ctx, &versions, false)...)
			for _, ver := range versions {
				e := windowsVersionBody{
					Enabled: ver.Enabled.ValueBool(),
					Major:   ver.Major.ValueString(),
				}
				if !ver.MinBuildNumber.IsNull() && !ver.MinBuildNumber.IsUnknown() {
					v := ver.MinBuildNumber.ValueString()
					e.MinBuildNumber = &v
				}
				if !ver.Editions.IsNull() && !ver.Editions.IsUnknown() {
					diags.Append(ver.Editions.ElementsAs(ctx, &e.Editions, false)...)
				}
				body.Versions = append(body.Versions, e)
			}
		}
		b.Windows = body
	}

	return b
}

func osVersionToState(ctx context.Context, b *osVersionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	// osVersion.linux.versions -> VersionsValue {distro, enabled, min_version}.
	linuxTypes := gen.LinuxValue{}.AttributeTypes(ctx)
	linux := types.ObjectNull(linuxTypes)
	if b.Linux != nil {
		verTypes := gen.VersionsValue{}.AttributeTypes(ctx)
		verElem := gen.VersionsValue{}.Type(ctx)
		versions := types.ListNull(verElem)
		if b.Linux.Versions != nil {
			elems := make([]attr.Value, 0, len(b.Linux.Versions))
			for _, ver := range b.Linux.Versions {
				distro := types.StringNull()
				if ver.Distro != nil {
					distro = types.StringValue(*ver.Distro)
				}
				minVersion := types.StringNull()
				if ver.MinVersion != nil {
					minVersion = types.StringValue(*ver.MinVersion)
				}
				ov, d := gen.NewVersionsValue(verTypes, map[string]attr.Value{
					"distro":      distro,
					"enabled":     types.BoolValue(ver.Enabled),
					"min_version": minVersion,
				})
				diags.Append(d...)
				elems = append(elems, ov)
			}
			lv, d := types.ListValue(verElem, elems)
			diags.Append(d...)
			versions = lv
		}
		anyVersion := types.BoolNull()
		if b.Linux.Any != nil {
			anyVersion = types.BoolValue(*b.Linux.Any)
		}
		lv, d := types.ObjectValue(linuxTypes, map[string]attr.Value{
			"any":      anyVersion,
			"versions": versions,
		})
		diags.Append(d...)
		linux = lv
	}

	// osVersion.macOS.versions -> Versions_Value {enabled, major, min_minor_version}.
	macTypes := gen.MacOs_Value{}.AttributeTypes(ctx)
	macOs := types.ObjectNull(macTypes)
	if b.MacOs != nil {
		verTypes := gen.Versions_Value{}.AttributeTypes(ctx)
		verElem := gen.Versions_Value{}.Type(ctx)
		versions := types.ListNull(verElem)
		if b.MacOs.Versions != nil {
			elems := make([]attr.Value, 0, len(b.MacOs.Versions))
			for _, ver := range b.MacOs.Versions {
				minMinor := types.StringNull()
				if ver.MinMinorVersion != nil {
					minMinor = types.StringValue(*ver.MinMinorVersion)
				}
				ov, d := gen.NewVersions_Value(verTypes, map[string]attr.Value{
					"enabled":           types.BoolValue(ver.Enabled),
					"major":             types.StringValue(ver.Major),
					"min_minor_version": minMinor,
				})
				diags.Append(d...)
				elems = append(elems, ov)
			}
			lv, d := types.ListValue(verElem, elems)
			diags.Append(d...)
			versions = lv
		}
		anyVersion := types.BoolNull()
		if b.MacOs.Any != nil {
			anyVersion = types.BoolValue(*b.MacOs.Any)
		}
		mv, d := types.ObjectValue(macTypes, map[string]attr.Value{
			"any":      anyVersion,
			"versions": versions,
		})
		diags.Append(d...)
		macOs = mv
	}

	// osVersion.windows.versions -> Versions__Value {editions, enabled, major, min_build_number}.
	windowsTypes := gen.WindowsValue{}.AttributeTypes(ctx)
	windows := types.ObjectNull(windowsTypes)
	if b.Windows != nil {
		verTypes := gen.Versions__Value{}.AttributeTypes(ctx)
		verElem := gen.Versions__Value{}.Type(ctx)
		versions := types.ListNull(verElem)
		if b.Windows.Versions != nil {
			elems := make([]attr.Value, 0, len(b.Windows.Versions))
			for _, ver := range b.Windows.Versions {
				minBuild := types.StringNull()
				if ver.MinBuildNumber != nil {
					minBuild = types.StringValue(*ver.MinBuildNumber)
				}
				ov, d := gen.NewVersions__Value(verTypes, map[string]attr.Value{
					"editions":         stringsToState(ver.Editions, diags),
					"enabled":          types.BoolValue(ver.Enabled),
					"major":            types.StringValue(ver.Major),
					"min_build_number": minBuild,
				})
				diags.Append(d...)
				elems = append(elems, ov)
			}
			lv, d := types.ListValue(verElem, elems)
			diags.Append(d...)
			versions = lv
		}
		anyVersion := types.BoolNull()
		if b.Windows.Any != nil {
			anyVersion = types.BoolValue(*b.Windows.Any)
		}
		wv, d := types.ObjectValue(windowsTypes, map[string]attr.Value{
			"any":      anyVersion,
			"versions": versions,
		})
		diags.Append(d...)
		windows = wv
	}

	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"linux":   linux,
		"mac_os":  macOs,
		"negate":  negate,
		"windows": windows,
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------------- registry

type registryPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	Negate  types.Bool `tfsdk:"negate"`
	RegKeys types.List `tfsdk:"reg_keys"`
}

type regKeyPlan struct {
	Path   types.String `tfsdk:"path"`
	Values types.List   `tfsdk:"values"`
}

type regValuePlan struct {
	Data  types.String `tfsdk:"data"`
	Name  types.String `tfsdk:"name"`
	Type_ types.String `tfsdk:"type_"`
}

type regValueBody struct {
	Data *string `json:"data,omitempty"`
	Name string  `json:"name"`
	Type *string `json:"type,omitempty"`
}

type regKeyBody struct {
	Path   string         `json:"path"`
	Values []regValueBody `json:"values,omitempty"`
}

type registryBody struct {
	Enabled bool         `json:"enabled"`
	Negate  *bool        `json:"negate,omitempty"`
	RegKeys []regKeyBody `json:"regKeys,omitempty"`
}

func registryToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *registryBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p registryPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &registryBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.RegKeys.IsNull() && !p.RegKeys.IsUnknown() {
		var keys []regKeyPlan
		diags.Append(p.RegKeys.ElementsAs(ctx, &keys, false)...)
		for _, k := range keys {
			e := regKeyBody{Path: k.Path.ValueString()}
			if !k.Values.IsNull() && !k.Values.IsUnknown() {
				var values []regValuePlan
				diags.Append(k.Values.ElementsAs(ctx, &values, false)...)
				for _, val := range values {
					item := regValueBody{Name: val.Name.ValueString()}
					if !val.Data.IsNull() && !val.Data.IsUnknown() {
						v := val.Data.ValueString()
						item.Data = &v
					}
					if !val.Type_.IsNull() && !val.Type_.IsUnknown() {
						v := val.Type_.ValueString()
						item.Type = &v
					}
					e.Values = append(e.Values, item)
				}
			}
			b.RegKeys = append(b.RegKeys, e)
		}
	}
	return b
}

func registryToState(ctx context.Context, b *registryBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	keyTypes := gen.RegKeysValue{}.AttributeTypes(ctx)
	keyElem := gen.RegKeysValue{}.Type(ctx)
	valueTypes := gen.ValuesValue{}.AttributeTypes(ctx)
	valueElem := gen.ValuesValue{}.Type(ctx)

	keys := types.ListNull(keyElem)
	if b.RegKeys != nil {
		keyElems := make([]attr.Value, 0, len(b.RegKeys))
		for _, k := range b.RegKeys {
			values := types.ListNull(valueElem)
			if k.Values != nil {
				valueElems := make([]attr.Value, 0, len(k.Values))
				for _, val := range k.Values {
					data := types.StringNull()
					if val.Data != nil {
						data = types.StringValue(*val.Data)
					}
					// type is a Go keyword, so the schema exposes it as type_.
					typeValue := types.StringNull()
					if val.Type != nil {
						typeValue = types.StringValue(*val.Type)
					}
					ov, d := gen.NewValuesValue(valueTypes, map[string]attr.Value{
						"data":  data,
						"name":  types.StringValue(val.Name),
						"type_": typeValue,
					})
					diags.Append(d...)
					valueElems = append(valueElems, ov)
				}
				lv, d := types.ListValue(valueElem, valueElems)
				diags.Append(d...)
				values = lv
			}

			ov, d := gen.NewRegKeysValue(keyTypes, map[string]attr.Value{
				"path":   types.StringValue(k.Path),
				"values": values,
			})
			diags.Append(d...)
			keyElems = append(keyElems, ov)
		}
		lv, d := types.ListValue(keyElem, keyElems)
		diags.Append(d...)
		keys = lv
	}

	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled":  types.BoolValue(b.Enabled),
		"negate":   negate,
		"reg_keys": keys,
	})
	diags.Append(d...)
	return v
}
