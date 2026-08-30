// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
)

// populated returns a controlsBody with every control non-nil, so a single pass
// exercises all 63 mappings.
func populated(t *testing.T) *controlsBody {
	t.Helper()
	w := &controlsBody{}
	v := reflect.ValueOf(w).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() == reflect.Ptr {
			f.Set(reflect.New(f.Type().Elem()))
		}
	}
	return w
}

// TestControlsToValue_MatchesSchema converts every control into state and fails on
// any diagnostic. This is what proves the tfsdk tags on the body structs line up
// with the generated schema: a misspelled or missing tag makes ObjectValueFrom
// report a type mismatch here rather than at apply time against a live tenant.
func TestControlsToValue_MatchesSchema(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics

	got := controlsToState(ctx, nil, populated(t), gen.ControlsValue{}.AttributeTypes(ctx), &diags)

	if diags.HasError() {
		for _, d := range diags.Errors() {
			t.Errorf("%s: %s", d.Summary(), d.Detail())
		}
		t.Fatalf("controlsToState produced %d error(s)", diags.ErrorsCount())
	}
	if got.IsNull() || got.IsUnknown() {
		t.Fatal("expected a known controls object")
	}
}

// TestControlsToValue_NilIsNull checks the absent case: the API omits controls it
// was never given, and those must land as null rather than unknown, or Terraform
// rejects the apply with "still indicated an unknown value".
func TestControlsToValue_NilIsNull(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics

	got := controlsToState(ctx, nil, &controlsBody{}, gen.ControlsValue{}.AttributeTypes(ctx), &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}

	obj, d := got.ToObjectValue(ctx)
	if d.HasError() {
		t.Fatalf("converting to object value: %v", d.Errors())
	}
	attrs := obj.Attributes()
	if len(attrs) != 63 {
		t.Fatalf("expected 63 control attributes, got %d", len(attrs))
	}
	for name, v := range attrs {
		if v.IsUnknown() {
			t.Errorf("control %q is unknown; an omitted control must be null", name)
		}
		if !v.IsNull() {
			t.Errorf("control %q should be null when the API omits it", name)
		}
	}
}

// TestControlsBody_JSONFieldNames pins the API field name of every control. Re-camelising
// the schema name gets javaScriptV8JitAndWebAssembly wrong, and the API ignores an
// unrecognised key rather than rejecting it — so a typo here silently drops the
// control instead of failing.
func TestControlsBody_JSONFieldNames(t *testing.T) {
	raw, err := json.Marshal(populated(t))
	if err != nil {
		t.Fatalf("marshalling controls: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshalling controls: %v", err)
	}

	want := []string{
		"advancedBrowserProtection", "allowedOrBlockedExtensions", "allowedPrinters",
		"authenticationFactor", "authenticationServerAllowlist", "autofillOfCreditCards",
		"autofillOfForms", "basicAuthenticationOverHttp", "blockExtensionsByPermissions",
		"browserHistory", "browserLock", "browserSelfProtection", "cast",
		"concurrentNumberOfDevices", "cookies", "cookiesProtection",
		"developerToolsForExtensions", "dnsOverHttps", "endProcessViaTaskManager",
		"enhancedTrackingProtection", "fileSystemApi", "flushBrowserData", "forceHttps",
		"googleCloudPrint", "hardwareBackedKeysProtection", "hideSensitiveDataFromExtensions",
		"internetExplorerCompatibilityMode", "javaScriptRunningFromOmnibox",
		"javaScriptV8JitAndWebAssembly", "kerberosDelegationAllowlist",
		"keyloggingProtection", "launchingExternalApplications", "legacyPasswordManager",
		"localFonts", "localNetworkAccessRestrictions", "mobilePasswordSaving",
		"nativeMessagingHosts", "notifications", "openLinksInExternalApps",
		"pagesWithInsecureContent", "pagesWithSslErrors", "passwordManager", "pdfium",
		"popups", "postQuantumKeySecurity", "printPreview", "quicProtocol",
		"remoteDebugging", "remoteHostFirewallTraversal", "restrictExtensionHostPermissions",
		"sensorsApi", "sessionRefresh", "strictOriginIsolation", "thirdPartyCookies",
		"trustedCertificateAuthorities", "userDataDirectoryProtection", "webBluetoothApi",
		"webClipboardApi", "webGlApi", "webHidApi", "webRtc", "webSerialApi", "webUsbApi",
	}
	if len(want) != 63 {
		t.Fatalf("test list is wrong: %d names, expected 63", len(want))
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing API field %q", k)
		}
	}
	for k := range got {
		if !slices.Contains(want, k) {
			t.Errorf("unexpected API field %q", k)
		}
	}
}

// TestControlsToBody_NullControlsIsNil covers the guard the API cares about: with
// no controls configured there is nothing to send, and the caller must not emit an
// empty object (the API enforces minProperties: 1).
func TestControlsToBody_NullControlsIsNil(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics

	if got := controlsToBody(ctx, gen.NewControlsValueNull(), &diags); got != nil {
		t.Errorf("expected nil for a null controls block, got %#v", got)
	}
	if got := controlsToBody(ctx, gen.NewControlsValueUnknown(), &diags); got != nil {
		t.Errorf("expected nil for an unknown controls block, got %#v", got)
	}
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags.Errors())
	}
}
