// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// Each gap is decoded twice: omitted, which is how the GET returns both a configured false and an unset
// value, and returned true, which is how drift arrives and must survive the decode.

func decode[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	return v
}

func wantBool(t *testing.T, name string, got *bool, want bool) {
	t.Helper()
	if got == nil {
		t.Errorf("%s = nil, want %v", name, want)
		return
	}
	if *got != want {
		t.Errorf("%s = %v, want %v", name, *got, want)
	}
}

func TestDecodeAccessMfaRequired(t *testing.T) {
	t.Parallel()

	omitted := decode[Access](t, `{"action": "allow"}`)
	wantBool(t, "omitted mfaRequired", omitted.MfaRequired, false)

	drifted := decode[Access](t, `{"action": "allow", "mfaRequired": true}`)
	wantBool(t, "returned mfaRequired", drifted.MfaRequired, true)
}

func TestDecodeClipboardDirections(t *testing.T) {
	t.Parallel()

	omitted := decode[ClipboardControl](t, `{"dataIn": {"active": true, "action": "block"}}`)
	if omitted.DataOut == nil || omitted.DataOut.Active {
		t.Errorf("omitted dataOut = %+v, want inactive", omitted.DataOut)
	}
	if omitted.DataIn == nil || !omitted.DataIn.Active {
		t.Errorf("returned dataIn = %+v, want active", omitted.DataIn)
	}

	omittedIn := decode[ClipboardControl](t, `{"dataOut": {"active": true, "action": "block"}}`)
	if omittedIn.DataIn == nil || omittedIn.DataIn.Active {
		t.Errorf("omitted dataIn = %+v, want inactive", omittedIn.DataIn)
	}
	if omittedIn.DataOut == nil || !omittedIn.DataOut.Active {
		t.Errorf("returned dataOut = %+v, want active", omittedIn.DataOut)
	}
}

func TestDecodeBeforeFileActionMfaRequired(t *testing.T) {
	t.Parallel()

	omitted := decode[BeforeFileAction](t, `{}`)
	wantBool(t, "omitted mfaRequired", omitted.MfaRequired, false)

	drifted := decode[BeforeFileAction](t, `{"mfaRequired": true}`)
	wantBool(t, "returned mfaRequired", drifted.MfaRequired, true)
}

func TestDecodeFormLoginBooleans(t *testing.T) {
	t.Parallel()

	omitted := decode[FormLoginControl](t, `{"action": "block"}`)
	wantBool(t, "omitted mfaRequired", omitted.MfaRequired, false)
	wantBool(t, "omitted accountProtection", omitted.AccountProtection, false)
	wantBool(t, "omitted sharedAccountProtection", omitted.SharedAccountProtection, false)

	drifted := decode[FormLoginControl](t, `{"action": "block", "mfaRequired": true, "accountProtection": true, "sharedAccountProtection": true}`)
	wantBool(t, "returned mfaRequired", drifted.MfaRequired, true)
	wantBool(t, "returned accountProtection", drifted.AccountProtection, true)
	wantBool(t, "returned sharedAccountProtection", drifted.SharedAccountProtection, true)
}

func TestDecodePasskeyLoginMfaRequired(t *testing.T) {
	t.Parallel()

	omitted := decode[PasskeyLoginControl](t, `{"action": "block"}`)
	wantBool(t, "omitted mfaRequired", omitted.MfaRequired, false)

	drifted := decode[PasskeyLoginControl](t, `{"action": "block", "mfaRequired": true}`)
	wantBool(t, "returned mfaRequired", drifted.MfaRequired, true)
}

func TestDecodeSocialLoginMfaRequired(t *testing.T) {
	t.Parallel()

	omitted := decode[SocialLoginControl](t, `{"action": "block"}`)
	wantBool(t, "omitted mfaRequired", omitted.MfaRequired, false)

	drifted := decode[SocialLoginControl](t, `{"action": "block", "mfaRequired": true}`)
	wantBool(t, "returned mfaRequired", drifted.MfaRequired, true)
}

func TestDecodeTrackingFlags(t *testing.T) {
	t.Parallel()

	for _, level := range []string{"off", "anonymized", "enhanced"} {
		omitted := decode[Tracking](t, `{"logLevel": "`+level+`"}`)
		wantBool(t, level+": omitted shouldLogQueryParams", omitted.ShouldLogQueryParams, false)
		// Not decoded: a tenant without the DLP tracking feature rejects them even as false.
		if omitted.DataSnippet != nil || omitted.EvidenceStorage != nil {
			t.Errorf("%s: omitted dataSnippet, evidenceStorage = %v, %v, want nil", level, omitted.DataSnippet, omitted.EvidenceStorage)
		}

		drifted := decode[Tracking](t, `{"logLevel": "`+level+`", "dataSnippet": true, "evidenceStorage": true, "shouldLogQueryParams": true}`)
		wantBool(t, level+": returned dataSnippet", drifted.DataSnippet, true)
		wantBool(t, level+": returned evidenceStorage", drifted.EvidenceStorage, true)
		wantBool(t, level+": returned shouldLogQueryParams", drifted.ShouldLogQueryParams, true)
	}

	// At "on" the server's default is true, so a missing value is not restored as false.
	on := decode[Tracking](t, `{"logLevel": "on"}`)
	if on.ShouldLogQueryParams != nil {
		t.Errorf("on: omitted shouldLogQueryParams = %v, want nil", *on.ShouldLogQueryParams)
	}
}

func TestDecodePreLoginRule(t *testing.T) {
	t.Parallel()

	preLogin := decode[Response](t, `{"authenticationState": "unauthenticated", "access": {"action": "allow"}, "tracking": {"logLevel": "off"}}`)
	wantBool(t, "pre-login access.mfaRequired", preLogin.Access.MfaRequired, false)
	if preLogin.Tracking.DataSnippet != nil || preLogin.Tracking.EvidenceStorage != nil || preLogin.Tracking.ShouldLogQueryParams != nil {
		t.Errorf("pre-login tracking = %+v, want dataSnippet, evidenceStorage and shouldLogQueryParams nil", *preLogin.Tracking)
	}

	standard := decode[Response](t, `{"access": {"action": "allow"}, "tracking": {"logLevel": "off"}}`)
	wantBool(t, "standard access.mfaRequired", standard.Access.MfaRequired, false)
	wantBool(t, "standard tracking.shouldLogQueryParams", standard.Tracking.ShouldLogQueryParams, false)
}

func accessWith(t *testing.T, set map[string]attr.Value) gen.AccessValue {
	t.Helper()
	ctx := context.Background()
	attrTypes := gen.AccessValue{}.AttributeTypes(ctx)
	access, d := gen.NewAccessValue(attrTypes, objectWith(t, attrTypes, set).Attributes())
	if d.HasError() {
		t.Fatal(d)
	}
	return access
}

func TestWebpageFrameTextRejectsEmpty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	text, ok := testkit.Attribute(t, Schema(ctx), "access.webpage_frame.text").(schema.StringAttribute)
	if !ok {
		t.Fatal("access.webpage_frame.text is not a string attribute")
	}

	cases := map[string]struct {
		value      types.String
		wantErrors int
	}{
		"empty":   {value: types.StringValue(""), wantErrors: 1},
		"set":     {value: types.StringValue("Confidential")},
		"unset":   {value: types.StringNull()},
		"unknown": {value: types.StringUnknown()},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			for _, v := range text.StringValidators() {
				resp := validator.StringResponse{}
				v.ValidateString(ctx, validator.StringRequest{Path: path.Root("text"), ConfigValue: tc.value}, &resp)
				diags.Append(resp.Diagnostics...)
			}
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestMergeOpenInPrismaBrowser(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	openTypes := gen.OpenInPrismaBrowserValue{}.AttributeTypes(ctx)
	accessTypes := gen.AccessValue{}.AttributeTypes(ctx)

	block := func(set map[string]attr.Value) attr.Value { return objectWith(t, openTypes, set) }
	dialog := knownObject(t, openTypes["custom_dialog_text"])
	const noBlock = `{"action": "allow"}`

	cases := map[string]struct {
		planned      attr.Value
		get          string
		wantBlock    bool
		wantRedirect *bool
		wantAuto     *bool
		wantDialog   bool
	}{
		"redirect false, block omitted": {
			planned:   block(map[string]attr.Value{"redirect_to_prisma_browser": types.BoolValue(false)}),
			get:       noBlock,
			wantBlock: true, wantRedirect: ptrBool(false),
		},
		"block not configured, omitted": {
			planned: nullOf(t, accessTypes["open_in_prisma_browser"]),
			get:     noBlock,
		},
		"block not configured, turned on elsewhere": {
			planned:   nullOf(t, accessTypes["open_in_prisma_browser"]),
			get:       `{"action": "allow", "openInPrismaBrowser": {"redirectToPrismaBrowser": true, "autoRedirectToPrismaBrowser": false}}`,
			wantBlock: true, wantRedirect: ptrBool(true), wantAuto: ptrBool(false),
		},
		"redirect false, turned on elsewhere": {
			planned:   block(map[string]attr.Value{"redirect_to_prisma_browser": types.BoolValue(false)}),
			get:       `{"action": "allow", "openInPrismaBrowser": {"redirectToPrismaBrowser": true, "autoRedirectToPrismaBrowser": false}}`,
			wantBlock: true, wantRedirect: ptrBool(true), wantAuto: ptrBool(false),
		},
		"redirect false with dialog text, block omitted": {
			planned:   block(map[string]attr.Value{"redirect_to_prisma_browser": types.BoolValue(false), "custom_dialog_text": dialog}),
			get:       noBlock,
			wantBlock: true, wantRedirect: ptrBool(false), wantDialog: true,
		},
		"redirect true, block omitted": {
			planned:   block(map[string]attr.Value{"redirect_to_prisma_browser": types.BoolValue(true)}),
			get:       noBlock,
			wantBlock: true, wantRedirect: ptrBool(true),
		},
		"redirect false, unknown auto redirect, block omitted": {
			planned:   block(map[string]attr.Value{"redirect_to_prisma_browser": types.BoolValue(false), "auto_redirect_to_prisma_browser": types.BoolUnknown()}),
			get:       noBlock,
			wantBlock: true, wantRedirect: ptrBool(false),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var diags diag.Diagnostics
			get := accessState(ctx, ptrAccess(decode[Access](t, tc.get)), &diags)
			planned := accessWith(t, map[string]attr.Value{"open_in_prisma_browser": tc.planned})

			merged := mergeOpenInPrismaBrowser(ctx, get, planned, &diags)

			if diags.HasError() {
				t.Fatal(diags)
			}
			if merged.OpenInPrismaBrowser.IsNull() != !tc.wantBlock {
				t.Fatalf("block null = %v, want %v", merged.OpenInPrismaBrowser.IsNull(), !tc.wantBlock)
			}
			if !tc.wantBlock {
				return
			}
			open, d := gen.NewOpenInPrismaBrowserValue(openTypes, merged.OpenInPrismaBrowser.Attributes())
			if d.HasError() {
				t.Fatal(d)
			}
			if got := open.RedirectToPrismaBrowser; got.IsNull() || got.ValueBool() != *tc.wantRedirect {
				t.Errorf("redirect_to_prisma_browser = %v, want %v", got, *tc.wantRedirect)
			}
			if tc.wantAuto == nil && !open.AutoRedirectToPrismaBrowser.IsNull() {
				t.Errorf("auto_redirect_to_prisma_browser = %v, want null", open.AutoRedirectToPrismaBrowser)
			}
			if tc.wantAuto != nil && (open.AutoRedirectToPrismaBrowser.IsNull() || open.AutoRedirectToPrismaBrowser.ValueBool() != *tc.wantAuto) {
				t.Errorf("auto_redirect_to_prisma_browser = %v, want %v", open.AutoRedirectToPrismaBrowser, *tc.wantAuto)
			}
			if open.CustomDialogText_.IsNull() == tc.wantDialog {
				t.Errorf("custom_dialog_text null = %v, want %v", open.CustomDialogText_.IsNull(), !tc.wantDialog)
			}
		})
	}
}

func ptrBool(b bool) *bool { return &b }

func ptrAccess(a Access) *Access { return &a }

func dataControlsWithFileProtection(t *testing.T, download, upload attr.Value) gen.DataControlsValue {
	t.Helper()
	ctx := context.Background()
	protectionTypes := gen.FileProtectionValue{}.AttributeTypes(ctx)
	controlTypes := gen.DataControlsValue{}.AttributeTypes(ctx)
	protection := objectWith(t, protectionTypes, map[string]attr.Value{"file_download": download, "file_upload": upload})
	controls, d := gen.NewDataControlsValue(controlTypes, objectWith(t, controlTypes, map[string]attr.Value{"file_protection": protection}).Attributes())
	if d.HasError() {
		t.Fatal(d)
	}
	return controls
}

func TestKeepBeforeFileActionWithoutPrompt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	downloadTypes := gen.FileDownloadValue{}.AttributeTypes(ctx)
	uploadTypes := gen.FileUploadValue{}.AttributeTypes(ctx)
	beforeDownloadTypes := gen.BeforeDownloadValue{}.AttributeTypes(ctx)
	beforeUploadTypes := gen.BeforeUploadValue{}.AttributeTypes(ctx)

	download := func(before attr.Value) attr.Value {
		return objectWith(t, downloadTypes, map[string]attr.Value{"action": types.StringValue("allow"), "before_download": before})
	}
	upload := func(before attr.Value) attr.Value {
		return objectWith(t, uploadTypes, map[string]attr.Value{"action": types.StringValue("allow"), "before_upload": before})
	}
	mfaFalseDownload := objectWith(t, beforeDownloadTypes, map[string]attr.Value{"mfa_required": types.BoolValue(false)})
	mfaFalseUpload := objectWith(t, beforeUploadTypes, map[string]attr.Value{"mfa_required": types.BoolValue(false)})
	mfaFalseWithPrompt := objectWith(t, beforeDownloadTypes, map[string]attr.Value{
		"mfa_required": types.BoolValue(false),
		"user_prompt":  knownObject(t, beforeDownloadTypes["user_prompt"]),
	})

	const blockDropped = `{"fileProtection": {"fileDownload": {"action": "allow", "applyOn": "any"}, "fileUpload": {"action": "allow", "applyOn": "any"}}}`
	cases := map[string]struct {
		configured   gen.DataControlsValue
		get          string
		wantDownload *bool
		wantUpload   *bool
	}{
		"configured mfa false, blocks dropped": {
			configured:   dataControlsWithFileProtection(t, download(mfaFalseDownload), upload(mfaFalseUpload)),
			get:          blockDropped,
			wantDownload: ptrBool(false),
			wantUpload:   ptrBool(false),
		},
		"unset, no blocks": {
			configured: dataControlsWithFileProtection(t, download(nullOf(t, downloadTypes["before_download"])), upload(nullOf(t, uploadTypes["before_upload"]))),
			get:        blockDropped,
		},
		"configured with more than mfa false": {
			configured: dataControlsWithFileProtection(t, download(mfaFalseWithPrompt), upload(nullOf(t, uploadTypes["before_upload"]))),
			get:        blockDropped,
		},
		"configured mfa false, turned on elsewhere": {
			configured:   dataControlsWithFileProtection(t, download(mfaFalseDownload), upload(nullOf(t, uploadTypes["before_upload"]))),
			get:          `{"fileProtection": {"fileDownload": {"action": "allow", "applyOn": "any", "beforeDownload": {"mfaRequired": true}}}}`,
			wantDownload: ptrBool(true),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			controls := decode[DataControls](t, tc.get)
			api := Response{DataControls: &controls}
			var diags diag.Diagnostics
			keepBeforeFileActionWithoutPrompt(context.Background(), &api, gen.AccessAndDataRuleModel{DataControls: tc.configured}, &diags)
			if diags.HasError() {
				t.Fatal(diags)
			}
			protection := api.DataControls.FileProtection
			if protection.FileDownload != nil {
				checkBefore(t, "beforeDownload", protection.FileDownload.BeforeDownload, tc.wantDownload)
			}
			if protection.FileUpload != nil {
				checkBefore(t, "beforeUpload", protection.FileUpload.BeforeUpload, tc.wantUpload)
			}
		})
	}
}

func checkBefore(t *testing.T, name string, got *BeforeFileAction, want *bool) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Errorf("%s = %+v, want none", name, *got)
		}
		return
	}
	if got == nil {
		t.Errorf("%s = none, want mfaRequired %v", name, *want)
		return
	}
	wantBool(t, name+".mfaRequired", got.MfaRequired, *want)
}

func TestValidateOpenInPrismaBrowser(t *testing.T) {
	t.Parallel()
	openTypes := gen.OpenInPrismaBrowserValue{}.AttributeTypes(context.Background())

	cases := map[string]struct {
		set        map[string]attr.Value
		wantErrors int
	}{
		"false alone": {set: map[string]attr.Value{"redirect_to_prisma_browser": types.BoolValue(false)}},
		"false with auto redirect false": {set: map[string]attr.Value{
			"redirect_to_prisma_browser": types.BoolValue(false), "auto_redirect_to_prisma_browser": types.BoolValue(false)}, wantErrors: 1},
		"false with auto redirect true": {set: map[string]attr.Value{
			"redirect_to_prisma_browser": types.BoolValue(false), "auto_redirect_to_prisma_browser": types.BoolValue(true)}, wantErrors: 1},
		"false with dialog text": {set: map[string]attr.Value{
			"redirect_to_prisma_browser": types.BoolValue(false), "custom_dialog_text": knownObject(t, openTypes["custom_dialog_text"])}, wantErrors: 1},
		"true with both": {set: map[string]attr.Value{
			"redirect_to_prisma_browser": types.BoolValue(true), "auto_redirect_to_prisma_browser": types.BoolValue(true),
			"custom_dialog_text": knownObject(t, openTypes["custom_dialog_text"])}},
		"false with unknown auto redirect": {set: map[string]attr.Value{
			"redirect_to_prisma_browser": types.BoolValue(false), "auto_redirect_to_prisma_browser": types.BoolUnknown()}},
		"false with unknown dialog text": {set: map[string]attr.Value{
			"redirect_to_prisma_browser": types.BoolValue(false), "custom_dialog_text": unknownOf(t, openTypes["custom_dialog_text"])}},
		"unknown redirect": {set: map[string]attr.Value{
			"redirect_to_prisma_browser": types.BoolUnknown(), "auto_redirect_to_prisma_browser": types.BoolValue(false)}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			open := objectWith(t, openTypes, tc.set)
			var diags diag.Diagnostics
			validateOpenInPrismaBrowser(context.Background(), accessWith(t, map[string]attr.Value{"open_in_prisma_browser": open}), &diags)
			if got := errorCount(diags); got != tc.wantErrors {
				t.Fatalf("errors = %d, want %d: %v", got, tc.wantErrors, diags.Errors())
			}
		})
	}
}

func TestKeepTrackingFlagsFromConfiguration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	trackingTypes := gen.TrackingValue{}.AttributeTypes(ctx)

	tracking := func(set map[string]attr.Value) gen.TrackingValue {
		v, d := gen.NewTrackingValue(trackingTypes, objectWith(t, trackingTypes, set).Attributes())
		if d.HasError() {
			t.Fatal(d)
		}
		return v
	}
	bothFalse := map[string]attr.Value{"log_level": types.StringValue("off"), "data_snippet": types.BoolValue(false), "evidence_storage": types.BoolValue(false)}
	unset := map[string]attr.Value{"log_level": types.StringValue("off")}

	cases := map[string]struct {
		configured map[string]attr.Value
		get        string
		want       *bool
	}{
		"configured false, omitted":        {configured: bothFalse, get: `{"tracking": {"logLevel": "off"}}`, want: ptrBool(false)},
		"unset, omitted":                   {configured: unset, get: `{"tracking": {"logLevel": "off"}}`},
		"configured false, turned on":      {configured: bothFalse, get: `{"tracking": {"logLevel": "off", "dataSnippet": true, "evidenceStorage": true}}`, want: ptrBool(true)},
		"configured false, pre-login rule": {configured: bothFalse, get: `{"authenticationState": "unauthenticated", "tracking": {"logLevel": "off"}}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			api := decode[Response](t, tc.get)
			keepTrackingFlagsFromConfiguration(&api, gen.AccessAndDataRuleModel{Tracking: tracking(tc.configured)})
			for field, got := range map[string]*bool{"dataSnippet": api.Tracking.DataSnippet, "evidenceStorage": api.Tracking.EvidenceStorage} {
				if tc.want == nil {
					if got != nil {
						t.Errorf("%s = %v, want nil", field, *got)
					}
					continue
				}
				wantBool(t, field, got, *tc.want)
			}
		})
	}
}
