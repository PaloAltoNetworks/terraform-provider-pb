// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_device_group"
)

// platformChecks is cloud-apps' Estimate* table in userdevicemodels/model/devicegroup.go; any other check is silently dropped.
var platformChecks = map[string][]string{
	"Desktop Browser": {
		"os_version", "serial_number", "device_type", "cs_zta_score", "system_integrity", "endpoint_protection",
		"os_password", "normal_osboot_mode", "device_manufacturer", "device_management", "browser_brand",
		"remote_connection", "screen_lock", "privileged_process", "registry", "location_services",
		"running_processes", "file_existence", "browser_eol", "firewall", "disk_encryption", "client_certificate",
	},
	"Mobile Browser": {
		"mobile_root_jail_break_status", "mobile_screen_lock", "mobile_device_manufacturers", "mobile_os_version",
		"mobile_device_type", "mobile_device_management", "device_manufacturer",
	},
	"Browser Extension": {"os_version", "browser_brand", "mobile_device_type"},
	"Chromebook":        {},
}

var registryHives = []string{`HKEY_LOCAL_MACHINE\`, `HKEY_CURRENT_USER\`, `HKEY_CLASSES_ROOT\`, `HKEY_USERS\`, `HKEY_CURRENT_CONFIG\`}

const maxRegistryKeys = 10

// csZtaScores is in the order the API keeps them when more than one is sent.
var csZtaScores = []string{"basic_score", "overall_score", "breakdown_scores"}

// requiredFields are required by the API once their parent is set, but soften_conditionally_required.py leaves them Optional+Computed, so the plan checks them.
var requiredFields = []string{
	"browser_brand.brands.brand",
	"client_certificate.issuer_certificates.dn",
	"client_certificate.issuer_certificates.raw",
	"client_certificate.issuer_certificates.serial_number",
	"cs_zta_score.breakdown_scores.os_score",
	"cs_zta_score.breakdown_scores.os_score.max",
	"cs_zta_score.breakdown_scores.os_score.min",
	"cs_zta_score.breakdown_scores.sensor_score",
	"cs_zta_score.breakdown_scores.sensor_score.max",
	"cs_zta_score.breakdown_scores.sensor_score.min",
	"cs_zta_score.overall_score.max",
	"cs_zta_score.overall_score.min",
	"device_management.systems.name",
	"device_manufacturer.selected_vendors.manufacturer",
	"endpoint_protection.last_definition_update.enabled",
	"endpoint_protection.last_definition_update.timeframe",
	"file_existence.mac_os.path",
	"file_existence.win.path",
	"mobile_device_management.systems.name",
	"mobile_os_version.android.any",
	"mobile_os_version.android.os",
	"mobile_os_version.android.os.enabled",
	"mobile_os_version.android.os.version",
	"mobile_os_version.ios.any",
	"mobile_os_version.ios.os",
	"mobile_os_version.ios.os.enabled",
	"mobile_os_version.ios.os.version",
	"os_password.complexity.enabled",
	"os_version.linux.versions.enabled",
	"os_version.mac_os.versions.enabled",
	"os_version.mac_os.versions.major",
	"os_version.windows.versions.enabled",
	"os_version.windows.versions.major",
	"registry.reg_keys.path",
	"registry.reg_keys.values.name",
	"running_processes.mac_os.name",
	"running_processes.win.name",
}

func init() {
	attrTypes := gen.AttributesValue{}.AttributeTypes(context.Background())
	for _, checks := range platformChecks {
		for _, c := range checks {
			if _, ok := attrTypes[c]; !ok {
				panic("devicegroup: " + c + " is not an attribute of attributes")
			}
		}
	}
}

// ValidateConfig turns the rules the API enforces with a vague 400 or 500, or by silently dropping input, into plan-time errors.
func (r *Resource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config gen.DeviceGroupModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validate(ctx, config, &resp.Diagnostics)
}

// validate skips anything unknown: an interpolated value resolves at apply, and validation runs again then.
func validate(ctx context.Context, m gen.DeviceGroupModel, diags *diag.Diagnostics) {
	if m.Attributes.IsNull() || m.Attributes.IsUnknown() {
		return
	}
	obj, d := m.Attributes.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return
	}
	checks := obj.Attributes()
	at := path.Root("attributes")

	if platform, ok := knownString(m.Platform); ok {
		validatePlatform(platform, checks, at, diags)
	}
	for _, field := range requiredFields {
		validateRequired(ctx, checks, strings.Split(field, "."), at, "attributes", diags)
	}
	if reg, ok := fieldsOf(ctx, checks["registry"]); ok {
		validateRegistry(ctx, reg, at.AtName("registry"), diags)
	}
	if mov, ok := fieldsOf(ctx, checks["mobile_os_version"]); ok {
		for _, os := range []string{"ios", "android"} {
			if o, ok := fieldsOf(ctx, mov[os]); ok {
				validateLatest(ctx, os, o["os"], at.AtName("mobile_os_version").AtName(os).AtName("os"), diags)
			}
		}
	}
	if zta, ok := fieldsOf(ctx, checks["cs_zta_score"]); ok {
		validateCsZtaScore(zta, at.AtName("cs_zta_score"), diags)
	}
	if dm, ok := fieldsOf(ctx, checks["device_manufacturer"]); ok {
		validateManufacturers(ctx, dm["selected_vendors"], at.AtName("device_manufacturer").AtName("selected_vendors"), diags)
	}
}

// validateRequired walks names through objects and every list entry, and reports the last name where its parent is set but it is null.
func validateRequired(ctx context.Context, fields map[string]attr.Value, names []string, at path.Path, parent string, diags *diag.Diagnostics) {
	name, v := names[0], fields[names[0]]
	if len(names) == 1 {
		if isNullFor(v) {
			diags.AddAttributeError(at.AtName(name), "Missing required attribute",
				fmt.Sprintf("%s is required in %s. The API rejects the request without it.", name, parent))
		}
		return
	}
	if l, ok := v.(basetypes.ListValue); ok && !l.IsNull() && !l.IsUnknown() {
		for i, e := range l.Elements() {
			if entry, ok := fieldsOf(ctx, e); ok {
				validateRequired(ctx, entry, names[1:], at.AtName(name).AtListIndex(i), "each "+name+" entry", diags)
			}
		}
		return
	}
	if nested, ok := fieldsOf(ctx, v); ok {
		validateRequired(ctx, nested, names[1:], at.AtName(name), name, diags)
	}
}

func validatePlatform(platform string, checks map[string]attr.Value, at path.Path, diags *diag.Diagnostics) {
	allowed, ok := platformChecks[platform]
	if !ok {
		return
	}
	for _, name := range sortedKeys(checks) {
		if !isSet(checks[name]) || slices.Contains(allowed, name) {
			continue
		}
		diags.AddAttributeError(at.AtName(name), "Posture check does not apply to this platform",
			fmt.Sprintf("attributes.%s does not apply to %s groups, and the API drops it without an error. "+
				"It applies to: %s. Remove it, or change platform.", name, platform, strings.Join(platformsOf(name), ", ")))
	}
}

// The API checks registry only when it is enabled, so a disabled block can hold anything.
func validateRegistry(ctx context.Context, reg map[string]attr.Value, at path.Path, diags *diag.Diagnostics) {
	if !isTrue(reg["enabled"]) {
		return
	}
	keysAt := at.AtName("reg_keys")
	n, known := listLength(reg["reg_keys"])
	switch {
	case isNullFor(reg["reg_keys"]) || (known && n == 0):
		diags.AddAttributeError(keysAt, "Registry check needs a key",
			"registry is enabled, so reg_keys must list at least one key. Add a key, or set enabled = false.")
		return
	case !known:
		return
	case n > maxRegistryKeys:
		diags.AddAttributeError(keysAt, "Too many registry keys",
			fmt.Sprintf("reg_keys lists %d keys, and the API accepts at most %d.", n, maxRegistryKeys))
		return
	}

	keys, _ := reg["reg_keys"].(basetypes.ListValue)
	for i, key := range keys.Elements() {
		fields, ok := fieldsOf(ctx, key)
		if !ok {
			continue
		}
		p, ok := knownString(fields["path"])
		if !ok {
			continue
		}
		pathAt := keysAt.AtListIndex(i).AtName("path")
		if p == "" {
			diags.AddAttributeError(pathAt, "Empty registry key path", "This path is empty. Each registry key needs one, such as HKEY_LOCAL_MACHINE\\SOFTWARE\\Vendor.")
			continue
		}
		if !slices.ContainsFunc(registryHives, func(h string) bool { return strings.HasPrefix(strings.ToUpper(p), h) }) {
			diags.AddAttributeError(pathAt, "Registry key outside a known hive",
				fmt.Sprintf("\"%s\" must start with one of %s (any letter case). Short forms such as HKLM\\ are rejected.", p, strings.Join(registryHives, " ")))
		}
	}
}

// The API counts every entry, enabled or not, and checks this even when mobile_os_version is disabled.
func validateLatest(ctx context.Context, os string, list attr.Value, at path.Path, diags *diag.Diagnostics) {
	l, ok := list.(basetypes.ListValue)
	if !ok || l.IsNull() || l.IsUnknown() || len(l.Elements()) == 0 {
		return
	}
	latest := 0
	for _, e := range l.Elements() {
		fields, ok := fieldsOf(ctx, e)
		if !ok {
			return
		}
		b, ok := fields["latest"].(basetypes.BoolValue)
		if !ok || b.IsUnknown() {
			return
		}
		if b.ValueBool() {
			latest++
		}
	}
	if latest != 1 {
		diags.AddAttributeError(at, "Mobile OS list needs exactly one latest entry",
			fmt.Sprintf("mobile_os_version.%s.os needs exactly one entry with latest = true, found %d. "+
				"The API checks this even when the check or the entry is disabled.", os, latest))
	}
}

func validateCsZtaScore(zta map[string]attr.Value, at path.Path, diags *diag.Diagnostics) {
	var set []string
	for _, s := range csZtaScores {
		if isSet(zta[s]) {
			set = append(set, s)
		}
	}
	if len(set) > 1 {
		diags.AddAttributeError(at, "Only one CrowdStrike ZTA score can be set",
			fmt.Sprintf("This sets %s. The API keeps %s and drops the rest without an error. Set only one of %s.", strings.Join(set, " and "), set[0], strings.Join(csZtaScores, ", ")))
	}
}

func validateManufacturers(ctx context.Context, list attr.Value, at path.Path, diags *diag.Diagnostics) {
	l, ok := list.(basetypes.ListValue)
	if !ok || l.IsNull() || l.IsUnknown() {
		return
	}
	seen := map[string]bool{}
	for i, e := range l.Elements() {
		fields, ok := fieldsOf(ctx, e)
		if !ok {
			continue
		}
		m, ok := knownString(fields["manufacturer"])
		if !ok {
			continue
		}
		if seen[m] {
			diags.AddAttributeError(at.AtListIndex(i).AtName("manufacturer"), "Manufacturer listed twice",
				fmt.Sprintf("%q is listed more than once. The API copies the first entry's models onto every duplicate. List it once with all its models.", m))
		}
		seen[m] = true
	}
}

func platformsOf(check string) []string {
	var out []string
	for platform, checks := range platformChecks {
		if slices.Contains(checks, check) {
			out = append(out, platform)
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]attr.Value) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// fieldsOf reads a known object, plain or generated; null and unknown give false, so nothing is reported for a block that is not there yet.
func fieldsOf(ctx context.Context, v attr.Value) (map[string]attr.Value, bool) {
	o, ok := v.(basetypes.ObjectValuable)
	if !ok || v.IsNull() || v.IsUnknown() {
		return nil, false
	}
	obj, d := o.ToObjectValue(ctx)
	if d.HasError() {
		return nil, false
	}
	return obj.Attributes(), true
}

func isSet(v attr.Value) bool { return v != nil && !v.IsNull() && !v.IsUnknown() }

// Definitely not there. Not the negation of isSet: an unknown is neither.
func isNullFor(v attr.Value) bool { return v == nil || v.IsNull() }

func isTrue(v attr.Value) bool {
	b, ok := v.(basetypes.BoolValue)
	return ok && !b.IsNull() && !b.IsUnknown() && b.ValueBool()
}

func knownString(v attr.Value) (string, bool) {
	s, ok := v.(basetypes.StringValue)
	if !ok || s.IsNull() || s.IsUnknown() {
		return "", false
	}
	return s.ValueString(), true
}

func listLength(v attr.Value) (int, bool) {
	l, ok := v.(basetypes.ListValue)
	if !ok || l.IsUnknown() {
		return 0, false
	}
	return len(l.Elements()), true
}
