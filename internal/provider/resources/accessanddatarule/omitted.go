// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/attr"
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

// mergeOpenInPrismaBrowser fills what the GET leaves out of access.open_in_prisma_browser from the plan
// (or prior state). For redirect_to_prisma_browser = false the GET drops the whole block, which is also
// what it returns when the block is unset, so a decode cannot tell the two apart. Values the GET returns
// win, so drift shows; a plan value that is still unknown is not copied. TW-61027: the API should return
// the block as sent.
func mergeOpenInPrismaBrowser(ctx context.Context, got, planned gen.AccessValue, diags *diag.Diagnostics) gen.AccessValue {
	if planned.IsNull() || planned.IsUnknown() || planned.OpenInPrismaBrowser.IsNull() || planned.OpenInPrismaBrowser.IsUnknown() {
		return got
	}
	if got.IsNull() || got.IsUnknown() {
		return got
	}
	blockTypes := gen.OpenInPrismaBrowserValue{}.AttributeTypes(ctx)
	plannedBlock, d := gen.NewOpenInPrismaBrowserValue(blockTypes, planned.OpenInPrismaBrowser.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	gotBlock := gen.NewOpenInPrismaBrowserValueNull()
	if !got.OpenInPrismaBrowser.IsNull() && !got.OpenInPrismaBrowser.IsUnknown() {
		gotBlock, d = gen.NewOpenInPrismaBrowserValue(blockTypes, got.OpenInPrismaBrowser.Attributes())
		diags.Append(d...)
		if d.HasError() {
			return got
		}
	}

	merged := gen.OpenInPrismaBrowserValue{
		AutoRedirectToPrismaBrowser: gotBlock.AutoRedirectToPrismaBrowser,
		CustomDialogText_:           gotBlock.CustomDialogText_,
		RedirectToPrismaBrowser:     gotBlock.RedirectToPrismaBrowser,
	}
	if gotBlock.AutoRedirectToPrismaBrowser.IsNull() && !plannedBlock.AutoRedirectToPrismaBrowser.IsUnknown() {
		merged.AutoRedirectToPrismaBrowser = plannedBlock.AutoRedirectToPrismaBrowser
	}
	if gotBlock.CustomDialogText_.IsNull() && !plannedBlock.CustomDialogText_.IsUnknown() {
		merged.CustomDialogText_ = plannedBlock.CustomDialogText_
	}
	if gotBlock.RedirectToPrismaBrowser.IsNull() && !plannedBlock.RedirectToPrismaBrowser.IsUnknown() {
		merged.RedirectToPrismaBrowser = plannedBlock.RedirectToPrismaBrowser
	}

	mergedBlock, d := gen.NewOpenInPrismaBrowserValue(blockTypes, map[string]attr.Value{
		"auto_redirect_to_prisma_browser": merged.AutoRedirectToPrismaBrowser,
		"custom_dialog_text":              merged.CustomDialogText_,
		"redirect_to_prisma_browser":      merged.RedirectToPrismaBrowser,
	})
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	mergedObject, d := mergedBlock.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	got.OpenInPrismaBrowser = mergedObject
	return got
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
