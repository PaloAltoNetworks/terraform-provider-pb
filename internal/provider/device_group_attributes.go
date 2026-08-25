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

// The device-posture tree: 28 checks that decide whether a device belongs to the
// group. Conventions follow security_rule_controls.go — <shape>Plan / <shape>Body,
// <shape>ToBody (plan -> payload) and <shape>ToState (payload -> state), with
// every field written out and API field names spelled in json tags.
//
// Unlike the rule controls, ToState takes only the response: the device-groups
// GET returns the attributes object it persisted, so there is nothing to fall
// back to. If a field turns out not to be echoed, that fallback goes in here
// rather than anywhere clever.
//
// Every check carries `enabled`; most also carry `negate`, which inverts the
// match. The checks that nest further live in device_group_attributes_nested.go.

type deviceGroupAttributesPlan struct {
	BrowserBrand              basetypes.ObjectValue `tfsdk:"browser_brand"`
	BrowserEol                basetypes.ObjectValue `tfsdk:"browser_eol"`
	ClientCertificate         basetypes.ObjectValue `tfsdk:"client_certificate"`
	CsZtaScore                basetypes.ObjectValue `tfsdk:"cs_zta_score"`
	DeviceManagement          basetypes.ObjectValue `tfsdk:"device_management"`
	DeviceManufacturer        basetypes.ObjectValue `tfsdk:"device_manufacturer"`
	DeviceType                basetypes.ObjectValue `tfsdk:"device_type"`
	DiskEncryption            basetypes.ObjectValue `tfsdk:"disk_encryption"`
	EndpointProtection        basetypes.ObjectValue `tfsdk:"endpoint_protection"`
	FileExistence             basetypes.ObjectValue `tfsdk:"file_existence"`
	Firewall                  basetypes.ObjectValue `tfsdk:"firewall"`
	LocationServices          basetypes.ObjectValue `tfsdk:"location_services"`
	MobileDeviceManagement    basetypes.ObjectValue `tfsdk:"mobile_device_management"`
	MobileDeviceManufacturers basetypes.ObjectValue `tfsdk:"mobile_device_manufacturers"`
	MobileDeviceType          basetypes.ObjectValue `tfsdk:"mobile_device_type"`
	MobileOsVersion           basetypes.ObjectValue `tfsdk:"mobile_os_version"`
	MobileRootJailBreakStatus basetypes.ObjectValue `tfsdk:"mobile_root_jail_break_status"`
	MobileScreenLock          basetypes.ObjectValue `tfsdk:"mobile_screen_lock"`
	NormalOsbootMode          basetypes.ObjectValue `tfsdk:"normal_osboot_mode"`
	OsPassword                basetypes.ObjectValue `tfsdk:"os_password"`
	OsVersion                 basetypes.ObjectValue `tfsdk:"os_version"`
	PrivilegedProcess         basetypes.ObjectValue `tfsdk:"privileged_process"`
	Registry                  basetypes.ObjectValue `tfsdk:"registry"`
	RemoteConnection          basetypes.ObjectValue `tfsdk:"remote_connection"`
	RunningProcesses          basetypes.ObjectValue `tfsdk:"running_processes"`
	ScreenLock                basetypes.ObjectValue `tfsdk:"screen_lock"`
	SerialNumber              basetypes.ObjectValue `tfsdk:"serial_number"`
	SystemIntegrity           basetypes.ObjectValue `tfsdk:"system_integrity"`
}

type deviceGroupAttributesBody struct {
	BrowserBrand              *browserBrandBody              `json:"browserBrand,omitempty"`
	BrowserEol                *toggleBody                    `json:"browserEol,omitempty"`
	ClientCertificate         *clientCertificateBody         `json:"clientCertificate,omitempty"`
	CsZtaScore                *csZtaScoreBody                `json:"csZtaScore,omitempty"`
	DeviceManagement          *deviceManagementBody          `json:"deviceManagement,omitempty"`
	DeviceManufacturer        *deviceManufacturerBody        `json:"deviceManufacturer,omitempty"`
	DeviceType                *deviceTypeBody                `json:"deviceType,omitempty"`
	DiskEncryption            *vendorToggleBody              `json:"diskEncryption,omitempty"`
	EndpointProtection        *endpointProtectionBody        `json:"endpointProtection,omitempty"`
	FileExistence             *fileExistenceBody             `json:"fileExistence,omitempty"`
	Firewall                  *vendorToggleBody              `json:"firewall,omitempty"`
	LocationServices          *toggleBody                    `json:"locationServices,omitempty"`
	MobileDeviceManagement    *mobileDeviceManagementBody    `json:"mobileDeviceManagement,omitempty"`
	MobileDeviceManufacturers *mobileDeviceManufacturersBody `json:"mobileDeviceManufacturers,omitempty"`
	MobileDeviceType          *mobileDeviceTypeBody          `json:"mobileDeviceType,omitempty"`
	MobileOsVersion           *mobileOsVersionBody           `json:"mobileOsVersion,omitempty"`
	MobileRootJailBreakStatus *enabledOnlyBody               `json:"mobileRootJailBreakStatus,omitempty"`
	MobileScreenLock          *enabledOnlyBody               `json:"mobileScreenLock,omitempty"`
	NormalOsbootMode          *toggleBody                    `json:"normalOSBootMode,omitempty"`
	OsPassword                *osPasswordBody                `json:"osPassword,omitempty"`
	OsVersion                 *osVersionBody                 `json:"osVersion,omitempty"`
	PrivilegedProcess         *toggleBody                    `json:"privilegedProcess,omitempty"`
	Registry                  *registryBody                  `json:"registry,omitempty"`
	RemoteConnection          *toggleBody                    `json:"remoteConnection,omitempty"`
	RunningProcesses          *runningProcessesBody          `json:"runningProcesses,omitempty"`
	ScreenLock                *toggleBody                    `json:"screenLock,omitempty"`
	SerialNumber              *serialNumberBody              `json:"serialNumber,omitempty"`
	SystemIntegrity           *toggleBody                    `json:"systemIntegrity,omitempty"`
}

func deviceGroupAttributesToBody(ctx context.Context, v gen.AttributesValue, diags *diag.Diagnostics) *deviceGroupAttributesBody {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	obj, d := v.ToObjectValue(ctx)
	diags.Append(d...)
	if diags.HasError() {
		return nil
	}

	var p deviceGroupAttributesPlan
	diags.Append(obj.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return nil
	}

	return &deviceGroupAttributesBody{
		BrowserBrand:              browserBrandToBody(ctx, p.BrowserBrand, diags),
		BrowserEol:                toggleToBody(ctx, p.BrowserEol, diags),
		ClientCertificate:         clientCertificateToBody(ctx, p.ClientCertificate, diags),
		CsZtaScore:                csZtaScoreToBody(ctx, p.CsZtaScore, diags),
		DeviceManagement:          deviceManagementToBody(ctx, p.DeviceManagement, diags),
		DeviceManufacturer:        deviceManufacturerToBody(ctx, p.DeviceManufacturer, diags),
		DeviceType:                deviceTypeToBody(ctx, p.DeviceType, diags),
		DiskEncryption:            vendorToggleToBody(ctx, p.DiskEncryption, diags),
		EndpointProtection:        endpointProtectionToBody(ctx, p.EndpointProtection, diags),
		FileExistence:             fileExistenceToBody(ctx, p.FileExistence, diags),
		Firewall:                  vendorToggleToBody(ctx, p.Firewall, diags),
		LocationServices:          toggleToBody(ctx, p.LocationServices, diags),
		MobileDeviceManagement:    mobileDeviceManagementToBody(ctx, p.MobileDeviceManagement, diags),
		MobileDeviceManufacturers: mobileDeviceManufacturersToBody(ctx, p.MobileDeviceManufacturers, diags),
		MobileDeviceType:          mobileDeviceTypeToBody(ctx, p.MobileDeviceType, diags),
		MobileOsVersion:           mobileOsVersionToBody(ctx, p.MobileOsVersion, diags),
		MobileRootJailBreakStatus: enabledOnlyToBody(ctx, p.MobileRootJailBreakStatus, diags),
		MobileScreenLock:          enabledOnlyToBody(ctx, p.MobileScreenLock, diags),
		NormalOsbootMode:          toggleToBody(ctx, p.NormalOsbootMode, diags),
		OsPassword:                osPasswordToBody(ctx, p.OsPassword, diags),
		OsVersion:                 osVersionToBody(ctx, p.OsVersion, diags),
		PrivilegedProcess:         toggleToBody(ctx, p.PrivilegedProcess, diags),
		Registry:                  registryToBody(ctx, p.Registry, diags),
		RemoteConnection:          toggleToBody(ctx, p.RemoteConnection, diags),
		RunningProcesses:          runningProcessesToBody(ctx, p.RunningProcesses, diags),
		ScreenLock:                toggleToBody(ctx, p.ScreenLock, diags),
		SerialNumber:              serialNumberToBody(ctx, p.SerialNumber, diags),
		SystemIntegrity:           toggleToBody(ctx, p.SystemIntegrity, diags),
	}
}

// deviceGroupAttributesToState maps the posture tree onto state.
//
// It takes the attribute types rather than naming a generated package, and
// returns a plain object for the caller to wrap in its own type. That is what
// lets the resource and both data sources share one implementation: the
// generator emits a separate copy of all 57 types per package, and a value built
// for one cannot be placed inside another.
func deviceGroupAttributesToState(ctx context.Context, b *deviceGroupAttributesBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"browser_brand":                 browserBrandToState(ctx, b.BrowserBrand, childTypes(attrTypes, "browser_brand"), diags),
		"browser_eol":                   toggleToState(b.BrowserEol, childTypes(attrTypes, "browser_eol"), diags),
		"client_certificate":            clientCertificateToState(ctx, b.ClientCertificate, childTypes(attrTypes, "client_certificate"), diags),
		"cs_zta_score":                  csZtaScoreToState(b.CsZtaScore, childTypes(attrTypes, "cs_zta_score"), diags),
		"device_management":             deviceManagementToState(ctx, b.DeviceManagement, childTypes(attrTypes, "device_management"), diags),
		"device_manufacturer":           deviceManufacturerToState(ctx, b.DeviceManufacturer, childTypes(attrTypes, "device_manufacturer"), diags),
		"device_type":                   deviceTypeToState(b.DeviceType, childTypes(attrTypes, "device_type"), diags),
		"disk_encryption":               vendorToggleToState(b.DiskEncryption, childTypes(attrTypes, "disk_encryption"), diags),
		"endpoint_protection":           endpointProtectionToState(b.EndpointProtection, childTypes(attrTypes, "endpoint_protection"), diags),
		"file_existence":                fileExistenceToState(ctx, b.FileExistence, childTypes(attrTypes, "file_existence"), diags),
		"firewall":                      vendorToggleToState(b.Firewall, childTypes(attrTypes, "firewall"), diags),
		"location_services":             toggleToState(b.LocationServices, childTypes(attrTypes, "location_services"), diags),
		"mobile_device_management":      mobileDeviceManagementToState(ctx, b.MobileDeviceManagement, childTypes(attrTypes, "mobile_device_management"), diags),
		"mobile_device_manufacturers":   mobileDeviceManufacturersToState(b.MobileDeviceManufacturers, childTypes(attrTypes, "mobile_device_manufacturers"), diags),
		"mobile_device_type":            mobileDeviceTypeToState(b.MobileDeviceType, childTypes(attrTypes, "mobile_device_type"), diags),
		"mobile_os_version":             mobileOsVersionToState(ctx, b.MobileOsVersion, childTypes(attrTypes, "mobile_os_version"), diags),
		"mobile_root_jail_break_status": enabledOnlyToState(b.MobileRootJailBreakStatus, childTypes(attrTypes, "mobile_root_jail_break_status"), diags),
		"mobile_screen_lock":            enabledOnlyToState(b.MobileScreenLock, childTypes(attrTypes, "mobile_screen_lock"), diags),
		"normal_osboot_mode":            toggleToState(b.NormalOsbootMode, childTypes(attrTypes, "normal_osboot_mode"), diags),
		"os_password":                   osPasswordToState(b.OsPassword, childTypes(attrTypes, "os_password"), diags),
		"os_version":                    osVersionToState(ctx, b.OsVersion, childTypes(attrTypes, "os_version"), diags),
		"privileged_process":            toggleToState(b.PrivilegedProcess, childTypes(attrTypes, "privileged_process"), diags),
		"registry":                      registryToState(ctx, b.Registry, childTypes(attrTypes, "registry"), diags),
		"remote_connection":             toggleToState(b.RemoteConnection, childTypes(attrTypes, "remote_connection"), diags),
		"running_processes":             runningProcessesToState(ctx, b.RunningProcesses, childTypes(attrTypes, "running_processes"), diags),
		"screen_lock":                   toggleToState(b.ScreenLock, childTypes(attrTypes, "screen_lock"), diags),
		"serial_number":                 serialNumberToState(b.SerialNumber, childTypes(attrTypes, "serial_number"), diags),
		"system_integrity":              toggleToState(b.SystemIntegrity, childTypes(attrTypes, "system_integrity"), diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ enabled + negate
//
// Seven checks are a bare on/off with an optional inversion: browserEol,
// locationServices, normalOSBootMode, privilegedProcess, remoteConnection,
// screenLock and systemIntegrity.

type togglePlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	Negate  types.Bool `tfsdk:"negate"`
}

type toggleBody struct {
	Enabled bool  `json:"enabled"`
	Negate  *bool `json:"negate,omitempty"`
}

func toggleToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *toggleBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p togglePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &toggleBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	return b
}

func toggleToState(b *toggleBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"negate":  negate,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- enabled only
//
// mobileRootJailBreakStatus and mobileScreenLock take no inversion.

type enabledOnlyPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type enabledOnlyBody struct {
	Enabled bool `json:"enabled"`
}

func enabledOnlyToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *enabledOnlyBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p enabledOnlyPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	return &enabledOnlyBody{Enabled: p.Enabled.ValueBool()}
}

func enabledOnlyToState(b *enabledOnlyBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------- any vendor / specific vendors
//
// diskEncryption and firewall share a shape: match any vendor, or name them.

type vendorTogglePlan struct {
	AnyVendor       types.Bool `tfsdk:"any_vendor"`
	Enabled         types.Bool `tfsdk:"enabled"`
	Negate          types.Bool `tfsdk:"negate"`
	SpecificVendors types.List `tfsdk:"specific_vendors"`
}

type vendorToggleBody struct {
	AnyVendor       *bool    `json:"anyVendor,omitempty"`
	Enabled         bool     `json:"enabled"`
	Negate          *bool    `json:"negate,omitempty"`
	SpecificVendors []string `json:"specificVendors,omitempty"`
}

func vendorToggleToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *vendorToggleBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p vendorTogglePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &vendorToggleBody{Enabled: p.Enabled.ValueBool()}
	if !p.AnyVendor.IsNull() && !p.AnyVendor.IsUnknown() {
		v := p.AnyVendor.ValueBool()
		b.AnyVendor = &v
	}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.SpecificVendors.IsNull() && !p.SpecificVendors.IsUnknown() {
		diags.Append(p.SpecificVendors.ElementsAs(ctx, &b.SpecificVendors, false)...)
	}
	return b
}

func vendorToggleToState(b *vendorToggleBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	anyVendor := types.BoolNull()
	if b.AnyVendor != nil {
		anyVendor = types.BoolValue(*b.AnyVendor)
	}
	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"any_vendor":       anyVendor,
		"enabled":          types.BoolValue(b.Enabled),
		"negate":           negate,
		"specific_vendors": stringsToState(b.SpecificVendors, diags),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- device_type

type deviceTypePlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	Negate  types.Bool `tfsdk:"negate"`
	Types   types.List `tfsdk:"types"`
}

type deviceTypeBody struct {
	Enabled bool     `json:"enabled"`
	Negate  *bool    `json:"negate,omitempty"`
	Types   []string `json:"types,omitempty"`
}

func deviceTypeToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *deviceTypeBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p deviceTypePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &deviceTypeBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.Types.IsNull() && !p.Types.IsUnknown() {
		diags.Append(p.Types.ElementsAs(ctx, &b.Types, false)...)
	}
	return b
}

func deviceTypeToState(b *deviceTypeBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"negate":  negate,
		"types":   stringsToState(b.Types, diags),
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------------- serial_number

type serialNumberPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	Negate  types.Bool `tfsdk:"negate"`
	Serials types.List `tfsdk:"serials"`
}

type serialNumberBody struct {
	Enabled bool     `json:"enabled"`
	Negate  *bool    `json:"negate,omitempty"`
	Serials []string `json:"serials,omitempty"`
}

func serialNumberToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *serialNumberBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p serialNumberPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &serialNumberBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.Serials.IsNull() && !p.Serials.IsUnknown() {
		diags.Append(p.Serials.ElementsAs(ctx, &b.Serials, false)...)
	}
	return b
}

func serialNumberToState(b *serialNumberBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"negate":  negate,
		"serials": stringsToState(b.Serials, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------- mobile_device_manufacturers

type mobileDeviceManufacturersPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	Vendors types.List `tfsdk:"vendors"`
}

type mobileDeviceManufacturersBody struct {
	Enabled bool     `json:"enabled"`
	Vendors []string `json:"vendors,omitempty"`
}

func mobileDeviceManufacturersToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *mobileDeviceManufacturersBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p mobileDeviceManufacturersPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &mobileDeviceManufacturersBody{Enabled: p.Enabled.ValueBool()}
	if !p.Vendors.IsNull() && !p.Vendors.IsUnknown() {
		diags.Append(p.Vendors.ElementsAs(ctx, &b.Vendors, false)...)
	}
	return b
}

func mobileDeviceManufacturersToState(b *mobileDeviceManufacturersBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"vendors": stringsToState(b.Vendors, diags),
	})
	diags.Append(d...)
	return v
}

// ------------------------------------------------------------ mobile_device_type

type mobileDeviceTypePlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
	Types   types.List `tfsdk:"types"`
}

type mobileDeviceTypeBody struct {
	Enabled bool     `json:"enabled"`
	Types   []string `json:"types,omitempty"`
}

func mobileDeviceTypeToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *mobileDeviceTypeBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p mobileDeviceTypePlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &mobileDeviceTypeBody{Enabled: p.Enabled.ValueBool()}
	if !p.Types.IsNull() && !p.Types.IsUnknown() {
		diags.Append(p.Types.ElementsAs(ctx, &b.Types, false)...)
	}
	return b
}

func mobileDeviceTypeToState(b *mobileDeviceTypeBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(b.Enabled),
		"types":   stringsToState(b.Types, diags),
	})
	diags.Append(d...)
	return v
}

// ---------------------------------------------------------------- os_password

type osPasswordPlan struct {
	Complexity basetypes.ObjectValue `tfsdk:"complexity"`
	Enabled    types.Bool            `tfsdk:"enabled"`
	MaxAge     types.Int64           `tfsdk:"max_age"`
	MinLength  types.Int64           `tfsdk:"min_length"`
	Negate     types.Bool            `tfsdk:"negate"`
}

type complexityPlan struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type complexityBody struct {
	Enabled bool `json:"enabled"`
}

type osPasswordBody struct {
	Complexity *complexityBody `json:"complexity,omitempty"`
	Enabled    bool            `json:"enabled"`
	MaxAge     *int64          `json:"maxAge,omitempty"`
	MinLength  *int64          `json:"minLength,omitempty"`
	Negate     *bool           `json:"negate,omitempty"`
}

func osPasswordToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *osPasswordBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p osPasswordPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &osPasswordBody{Enabled: p.Enabled.ValueBool()}
	if !p.MaxAge.IsNull() && !p.MaxAge.IsUnknown() {
		v := p.MaxAge.ValueInt64()
		b.MaxAge = &v
	}
	if !p.MinLength.IsNull() && !p.MinLength.IsUnknown() {
		v := p.MinLength.ValueInt64()
		b.MinLength = &v
	}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.Complexity.IsNull() && !p.Complexity.IsUnknown() {
		var c complexityPlan
		diags.Append(p.Complexity.As(ctx, &c, basetypes.ObjectAsOptions{})...)
		b.Complexity = &complexityBody{Enabled: c.Enabled.ValueBool()}
	}
	return b
}

func osPasswordToState(b *osPasswordBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	complexityTypes := childTypes(attrTypes, "complexity")
	complexity := types.ObjectNull(complexityTypes)
	if b.Complexity != nil {
		cv, d := types.ObjectValue(complexityTypes, map[string]attr.Value{
			"enabled": types.BoolValue(b.Complexity.Enabled),
		})
		diags.Append(d...)
		complexity = cv
	}

	maxAge := types.Int64Null()
	if b.MaxAge != nil {
		maxAge = types.Int64Value(*b.MaxAge)
	}
	minLength := types.Int64Null()
	if b.MinLength != nil {
		minLength = types.Int64Value(*b.MinLength)
	}
	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"complexity": complexity,
		"enabled":    types.BoolValue(b.Enabled),
		"max_age":    maxAge,
		"min_length": minLength,
		"negate":     negate,
	})
	diags.Append(d...)
	return v
}

// -------------------------------------------------------- endpoint_protection

type endpointProtectionPlan struct {
	Enabled              types.Bool            `tfsdk:"enabled"`
	LastDefinitionUpdate basetypes.ObjectValue `tfsdk:"last_definition_update"`
	Negate               types.Bool            `tfsdk:"negate"`
	SelectedVendors      types.List            `tfsdk:"selected_vendors"`
}

type lastDefinitionUpdatePlan struct {
	Enabled   types.Bool   `tfsdk:"enabled"`
	Timeframe types.String `tfsdk:"timeframe"`
}

type lastDefinitionUpdateBody struct {
	Enabled   bool   `json:"enabled"`
	Timeframe string `json:"timeframe"`
}

type endpointProtectionBody struct {
	Enabled              bool                      `json:"enabled"`
	LastDefinitionUpdate *lastDefinitionUpdateBody `json:"lastDefinitionUpdate,omitempty"`
	Negate               *bool                     `json:"negate,omitempty"`
	SelectedVendors      []string                  `json:"selectedVendors,omitempty"`
}

func endpointProtectionToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *endpointProtectionBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}
	var p endpointProtectionPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)

	b := &endpointProtectionBody{Enabled: p.Enabled.ValueBool()}
	if !p.Negate.IsNull() && !p.Negate.IsUnknown() {
		v := p.Negate.ValueBool()
		b.Negate = &v
	}
	if !p.SelectedVendors.IsNull() && !p.SelectedVendors.IsUnknown() {
		diags.Append(p.SelectedVendors.ElementsAs(ctx, &b.SelectedVendors, false)...)
	}
	if !p.LastDefinitionUpdate.IsNull() && !p.LastDefinitionUpdate.IsUnknown() {
		var l lastDefinitionUpdatePlan
		diags.Append(p.LastDefinitionUpdate.As(ctx, &l, basetypes.ObjectAsOptions{})...)
		b.LastDefinitionUpdate = &lastDefinitionUpdateBody{
			Enabled:   l.Enabled.ValueBool(),
			Timeframe: l.Timeframe.ValueString(),
		}
	}
	return b
}

func endpointProtectionToState(b *endpointProtectionBody, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if b == nil {
		return types.ObjectNull(attrTypes)
	}

	lastTypes := childTypes(attrTypes, "last_definition_update")
	last := types.ObjectNull(lastTypes)
	if b.LastDefinitionUpdate != nil {
		lv, d := types.ObjectValue(lastTypes, map[string]attr.Value{
			"enabled":   types.BoolValue(b.LastDefinitionUpdate.Enabled),
			"timeframe": types.StringValue(b.LastDefinitionUpdate.Timeframe),
		})
		diags.Append(d...)
		last = lv
	}

	negate := types.BoolNull()
	if b.Negate != nil {
		negate = types.BoolValue(*b.Negate)
	}

	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"enabled":                types.BoolValue(b.Enabled),
		"last_definition_update": last,
		"negate":                 negate,
		"selected_vendors":       stringsToState(b.SelectedVendors, diags),
	})
	diags.Append(d...)
	return v
}
