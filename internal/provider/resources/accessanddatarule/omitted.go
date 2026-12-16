// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
)

// The API leaves some accepted values out of its responses. Where a missing value can mean only one
// thing, the decode puts it back so state matches the configuration. Each line goes when its ticket
// is fixed. This runs on every response: the GET, a write and a dry run, so plan and state agree.

func falseIfMissing(value **bool) {
	if *value == nil {
		falseValue := false
		*value = &falseValue
	}
}

func (a *Access) UnmarshalJSON(data []byte) error {
	type plain Access
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*a = Access(v)
	falseIfMissing(&a.MfaRequired) // TW-61015, TW-58927: access.mfaRequired omitted on pre-login and built-in rules
	return nil
}

func (c *ClipboardControl) UnmarshalJSON(data []byte) error {
	type plain ClipboardControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*c = ClipboardControl(v)
	if c.DataIn == nil {
		c.DataIn = &ClipboardControlOptions{Active: false} // TW-61026: clipboard.dataIn omitted when inactive
	}
	if c.DataOut == nil {
		c.DataOut = &ClipboardControlOptions{Active: false} // TW-61026: clipboard.dataOut omitted when inactive
	}
	return nil
}

func (b *BeforeFileAction) UnmarshalJSON(data []byte) error {
	type plain BeforeFileAction
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*b = BeforeFileAction(v)
	falseIfMissing(&b.MfaRequired) // TW-61016: beforeDownload/beforeUpload.mfaRequired omitted when false
	return nil
}

func (f *FormLoginControl) UnmarshalJSON(data []byte) error {
	type plain FormLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*f = FormLoginControl(v)
	falseIfMissing(&f.MfaRequired)             // TW-61023: formLogin.mfaRequired omitted when false
	falseIfMissing(&f.AccountProtection)       // TW-61023: formLogin.accountProtection omitted when false
	falseIfMissing(&f.SharedAccountProtection) // TW-61023: formLogin.sharedAccountProtection omitted when false
	return nil
}

func (p *PasskeyLoginControl) UnmarshalJSON(data []byte) error {
	type plain PasskeyLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*p = PasskeyLoginControl(v)
	falseIfMissing(&p.MfaRequired) // TW-61023: passkeyLogin.mfaRequired omitted when false
	return nil
}

func (s *SocialLoginControl) UnmarshalJSON(data []byte) error {
	type plain SocialLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*s = SocialLoginControl(v)
	falseIfMissing(&s.MfaRequired) // TW-61023: socialLogin.mfaRequired omitted when false
	return nil
}

func (t *Tracking) UnmarshalJSON(data []byte) error {
	type plain Tracking
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*t = Tracking(v)
	// At "on" a missing value is the server default, true, which the response does return.
	if t.LogLevel == "off" || t.LogLevel == "anonymized" || t.LogLevel == "enhanced" {
		falseIfMissing(&t.ShouldLogQueryParams) // TW-51908: tracking.shouldLogQueryParams omitted unless logLevel is on
	}
	return nil
}

// A pre-login rule rejects every tracking field but logLevel off and sessionRecording false, so a
// restored false must not reach the plan and be sent back.
func (r *Response) UnmarshalJSON(data []byte) error {
	type plain Response
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*r = Response(v)
	if r.AuthenticationState != nil && *r.AuthenticationState == "unauthenticated" && r.Tracking != nil {
		r.Tracking.ShouldLogQueryParams = nil
	}
	return nil
}

// keepOpenInPrismaBrowserWithoutRedirect covers a gap a decode cannot: for
// redirectToPrismaBrowser = false the GET drops the whole openInPrismaBrowser block, which is also
// what it returns when the block is unset. So the configured block is kept, and only when it holds
// nothing else, so anything more the server drops still fails the apply. TW-61027: the API should
// return the block as sent.
func keepOpenInPrismaBrowserWithoutRedirect(ctx context.Context, api *Response, current gen.AccessAndDataRuleModel, diags *diag.Diagnostics) {
	if api.Access == nil || api.Access.OpenInPrismaBrowser != nil {
		return
	}
	if current.Access.IsNull() || current.Access.IsUnknown() || current.Access.OpenInPrismaBrowser.IsNull() || current.Access.OpenInPrismaBrowser.IsUnknown() {
		return
	}
	configured, d := gen.NewOpenInPrismaBrowserValue(gen.OpenInPrismaBrowserValue{}.AttributeTypes(ctx), current.Access.OpenInPrismaBrowser.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}
	redirect := configured.RedirectToPrismaBrowser
	if redirect.IsNull() || redirect.IsUnknown() || redirect.ValueBool() {
		return
	}
	if !configured.AutoRedirectToPrismaBrowser.IsNull() || !configured.CustomDialogText_.IsNull() {
		return
	}
	redirectFalse := false
	api.Access.OpenInPrismaBrowser = &OpenInPrismaBrowser{RedirectToPrismaBrowser: &redirectFalse}
}

// keepBeforeFileActionWithoutPrompt is the same gap for beforeDownload and beforeUpload: when
// {mfaRequired: false} is all the block holds, the GET drops the block. TW-61016.
func keepBeforeFileActionWithoutPrompt(ctx context.Context, api *Response, current gen.AccessAndDataRuleModel, diags *diag.Diagnostics) {
	if api.DataControls == nil || api.DataControls.FileProtection == nil {
		return
	}
	if current.DataControls.IsNull() || current.DataControls.IsUnknown() || current.DataControls.FileProtection.IsNull() || current.DataControls.FileProtection.IsUnknown() {
		return
	}
	protection, d := gen.NewFileProtectionValue(gen.FileProtectionValue{}.AttributeTypes(ctx), current.DataControls.FileProtection.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return
	}

	download := api.DataControls.FileProtection.FileDownload
	if download != nil && download.BeforeDownload == nil && !protection.FileDownload.IsNull() && !protection.FileDownload.IsUnknown() {
		configuredDownload, d := gen.NewFileDownloadValue(gen.FileDownloadValue{}.AttributeTypes(ctx), protection.FileDownload.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !configuredDownload.BeforeDownload.IsNull() && !configuredDownload.BeforeDownload.IsUnknown() {
			before, d := gen.NewBeforeDownloadValue(gen.BeforeDownloadValue{}.AttributeTypes(ctx), configuredDownload.BeforeDownload.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !before.MfaRequired.IsNull() && !before.MfaRequired.IsUnknown() && !before.MfaRequired.ValueBool() && before.UserPrompt___.IsNull() {
				mfaRequired := false
				download.BeforeDownload = &BeforeFileAction{MfaRequired: &mfaRequired}
			}
		}
	}

	upload := api.DataControls.FileProtection.FileUpload
	if upload != nil && upload.BeforeUpload == nil && !protection.FileUpload.IsNull() && !protection.FileUpload.IsUnknown() {
		configuredUpload, d := gen.NewFileUploadValue(gen.FileUploadValue{}.AttributeTypes(ctx), protection.FileUpload.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return
		}
		if !configuredUpload.BeforeUpload.IsNull() && !configuredUpload.BeforeUpload.IsUnknown() {
			before, d := gen.NewBeforeUploadValue(gen.BeforeUploadValue{}.AttributeTypes(ctx), configuredUpload.BeforeUpload.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return
			}
			if !before.MfaRequired.IsNull() && !before.MfaRequired.IsUnknown() && !before.MfaRequired.ValueBool() && before.UserPrompt____.IsNull() {
				mfaRequired := false
				upload.BeforeUpload = &BeforeFileAction{MfaRequired: &mfaRequired}
			}
		}
	}
}

// keepTrackingFlagsFromConfiguration keeps tracking.dataSnippet and evidenceStorage = false, which the GET
// leaves out, only when the plan or prior state holds them. They are not decoded back: on a tenant without
// the DLP tracking feature the API rejects both even as false (403), so a filled-in false sent back on the
// next write would fail. A pre-login rule rejects them too. TW-51908.
func keepTrackingFlagsFromConfiguration(api *Response, current gen.AccessAndDataRuleModel) {
	if api.Tracking == nil || (api.AuthenticationState != nil && *api.AuthenticationState == "unauthenticated") {
		return
	}
	configured := current.Tracking
	if configured.IsNull() || configured.IsUnknown() {
		return
	}
	if api.Tracking.DataSnippet == nil && !configured.DataSnippet.IsNull() && !configured.DataSnippet.IsUnknown() && !configured.DataSnippet.ValueBool() {
		dataSnippet := false
		api.Tracking.DataSnippet = &dataSnippet
	}
	if api.Tracking.EvidenceStorage == nil && !configured.EvidenceStorage.IsNull() && !configured.EvidenceStorage.IsUnknown() && !configured.EvidenceStorage.ValueBool() {
		evidenceStorage := false
		api.Tracking.EvidenceStorage = &evidenceStorage
	}
}
