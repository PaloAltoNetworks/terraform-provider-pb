// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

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

// keepOmittedValuesForOpenInPrismaBrowser decides access.open_in_prisma_browser: the GET is the baseline, and the
// plan (or prior state) is picked only where the GET dropped what the server drops. With
// redirect_to_prisma_browser = false the GET returns no block, which is also what it returns for an unset
// block, so a decode cannot tell the two apart. With true the server returns the block, so a missing one
// is drift and the GET stays. A plan value that is still unknown is not picked. TW-61027: the API should
// return the block as sent.
func keepOmittedValuesForOpenInPrismaBrowser(ctx context.Context, got, planned gen.AccessValue, diags *diag.Diagnostics) gen.AccessValue {
	if got.IsNull() || got.IsUnknown() {
		return got
	}
	if planned.IsNull() || planned.IsUnknown() || planned.OpenInPrismaBrowser.IsNull() || planned.OpenInPrismaBrowser.IsUnknown() {
		return got
	}

	blockTypes := gen.OpenInPrismaBrowserValue{}.AttributeTypes(ctx)
	plannedBlock, d := gen.NewOpenInPrismaBrowserValue(blockTypes, planned.OpenInPrismaBrowser.Attributes())
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	if plannedBlock.RedirectToPrismaBrowser.IsNull() || plannedBlock.RedirectToPrismaBrowser.IsUnknown() || plannedBlock.RedirectToPrismaBrowser.ValueBool() {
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

	picked := gotBlock
	if gotBlock.AutoRedirectToPrismaBrowser.IsNull() && !plannedBlock.AutoRedirectToPrismaBrowser.IsUnknown() {
		picked.AutoRedirectToPrismaBrowser = plannedBlock.AutoRedirectToPrismaBrowser
	}
	if gotBlock.CustomDialogText_.IsNull() && !plannedBlock.CustomDialogText_.IsUnknown() {
		picked.CustomDialogText_ = plannedBlock.CustomDialogText_
	}
	if gotBlock.RedirectToPrismaBrowser.IsNull() && !plannedBlock.RedirectToPrismaBrowser.IsUnknown() {
		picked.RedirectToPrismaBrowser = plannedBlock.RedirectToPrismaBrowser
	}

	pickedBlock, d := gen.NewOpenInPrismaBrowserValue(blockTypes, map[string]attr.Value{
		"auto_redirect_to_prisma_browser": picked.AutoRedirectToPrismaBrowser,
		"custom_dialog_text":              picked.CustomDialogText_,
		"redirect_to_prisma_browser":      picked.RedirectToPrismaBrowser,
	})
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	pickedObject, d := pickedBlock.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	got.OpenInPrismaBrowser = pickedObject
	return got
}

// TW-61016: the API should return before_download as sent. With mfa_required = false the GET drops the
// whole block, so the plan is kept; for true the server returns the block, so a missing one is drift.
func keepOmittedBeforeDownload(gotBeforeDownload, plannedBeforeDownload gen.BeforeDownloadValue) (kept gen.BeforeDownloadValue, ok bool) {
	if plannedBeforeDownload.MfaRequired.IsNull() || plannedBeforeDownload.MfaRequired.IsUnknown() || plannedBeforeDownload.MfaRequired.ValueBool() {
		return gotBeforeDownload, false
	}
	kept = gotBeforeDownload
	if gotBeforeDownload.MfaRequired.IsNull() && !plannedBeforeDownload.MfaRequired.IsUnknown() {
		kept.MfaRequired = plannedBeforeDownload.MfaRequired
	}
	if gotBeforeDownload.UserPrompt___.IsNull() && !plannedBeforeDownload.UserPrompt___.IsUnknown() {
		kept.UserPrompt___ = plannedBeforeDownload.UserPrompt___
	}
	return kept, true
}

// TW-61016: the API should return before_upload as sent. With mfa_required = false the GET drops the
// whole block, so the plan is kept; for true the server returns the block, so a missing one is drift.
func keepOmittedBeforeUpload(gotBefore, plannedBefore gen.BeforeUploadValue) (kept gen.BeforeUploadValue, ok bool) {
	if plannedBefore.MfaRequired.IsNull() || plannedBefore.MfaRequired.IsUnknown() || plannedBefore.MfaRequired.ValueBool() {
		return gotBefore, false
	}
	kept = gotBefore
	if gotBefore.MfaRequired.IsNull() && !plannedBefore.MfaRequired.IsUnknown() {
		kept.MfaRequired = plannedBefore.MfaRequired
	}
	if gotBefore.UserPrompt____.IsNull() && !plannedBefore.UserPrompt____.IsUnknown() {
		kept.UserPrompt____ = plannedBefore.UserPrompt____
	}
	return kept, true
}

// keepOmittedValuesForBeforeFilesActions is the plumbing for the two decisions above: it takes the
// before_download and before_upload blocks out of the GET and the plan, applies them, and puts the
// result back into the GET's data_controls.
func keepOmittedValuesForBeforeFilesActions(ctx context.Context, got, planned gen.DataControlsValue, diags *diag.Diagnostics) gen.DataControlsValue {
	if got.IsNull() || got.IsUnknown() || planned.IsNull() || planned.IsUnknown() {
		return got
	}
	if got.FileProtection.IsNull() || got.FileProtection.IsUnknown() || planned.FileProtection.IsNull() || planned.FileProtection.IsUnknown() {
		return got
	}
	protectionTypes := gen.FileProtectionValue{}.AttributeTypes(ctx)
	gotProtection, d := gen.NewFileProtectionValue(protectionTypes, got.FileProtection.Attributes())
	diags.Append(d...)
	plannedProtection, d2 := gen.NewFileProtectionValue(protectionTypes, planned.FileProtection.Attributes())
	diags.Append(d2...)
	if d.HasError() || d2.HasError() {
		return got
	}
	protectionAttrs := got.FileProtection.Attributes()

	if !gotProtection.FileDownload.IsNull() && !gotProtection.FileDownload.IsUnknown() && !plannedProtection.FileDownload.IsNull() && !plannedProtection.FileDownload.IsUnknown() {
		downloadTypes := gen.FileDownloadValue{}.AttributeTypes(ctx)
		gotDownload, d := gen.NewFileDownloadValue(downloadTypes, gotProtection.FileDownload.Attributes())
		diags.Append(d...)
		plannedDownload, d2 := gen.NewFileDownloadValue(downloadTypes, plannedProtection.FileDownload.Attributes())
		diags.Append(d2...)
		if d.HasError() || d2.HasError() {
			return got
		}

		if !plannedDownload.BeforeDownload.IsNull() && !plannedDownload.BeforeDownload.IsUnknown() {
			beforeTypes := gen.BeforeDownloadValue{}.AttributeTypes(ctx)
			plannedBeforeDownload, d := gen.NewBeforeDownloadValue(beforeTypes, plannedDownload.BeforeDownload.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return got
			}
			gotBeforeDownload := gen.BeforeDownloadValue{
				MfaRequired:   types.BoolNull(),
				UserPrompt___: types.ObjectNull(gen.UserPrompt___Value{}.AttributeTypes(ctx)),
			}
			if !gotDownload.BeforeDownload.IsNull() && !gotDownload.BeforeDownload.IsUnknown() {
				gotBeforeDownload, d = gen.NewBeforeDownloadValue(beforeTypes, gotDownload.BeforeDownload.Attributes())
				diags.Append(d...)
				if d.HasError() {
					return got
				}
			}

			if kept, ok := keepOmittedBeforeDownload(gotBeforeDownload, plannedBeforeDownload); ok { // the acutal code which keeps the omitted values
				keptBlock, d := gen.NewBeforeDownloadValue(beforeTypes, map[string]attr.Value{
					"mfa_required": kept.MfaRequired,
					"user_prompt":  kept.UserPrompt___,
				})
				diags.Append(d...)
				keptObject, d2 := keptBlock.ToObjectValue(ctx)
				diags.Append(d2...)
				if d.HasError() || d2.HasError() {
					return got
				}
				downloadAttrs := gotProtection.FileDownload.Attributes()
				downloadAttrs["before_download"] = keptObject
				download, d := types.ObjectValue(downloadTypes, downloadAttrs)
				diags.Append(d...)
				if d.HasError() {
					return got
				}
				protectionAttrs["file_download"] = download
			}
		}
	}

	if !gotProtection.FileUpload.IsNull() && !gotProtection.FileUpload.IsUnknown() && !plannedProtection.FileUpload.IsNull() && !plannedProtection.FileUpload.IsUnknown() {
		uploadTypes := gen.FileUploadValue{}.AttributeTypes(ctx)
		gotUpload, d := gen.NewFileUploadValue(uploadTypes, gotProtection.FileUpload.Attributes())
		diags.Append(d...)
		plannedUpload, d2 := gen.NewFileUploadValue(uploadTypes, plannedProtection.FileUpload.Attributes())
		diags.Append(d2...)
		if d.HasError() || d2.HasError() {
			return got
		}

		if !plannedUpload.BeforeUpload.IsNull() && !plannedUpload.BeforeUpload.IsUnknown() {
			beforeTypes := gen.BeforeUploadValue{}.AttributeTypes(ctx)
			plannedBefore, d := gen.NewBeforeUploadValue(beforeTypes, plannedUpload.BeforeUpload.Attributes())
			diags.Append(d...)
			if d.HasError() {
				return got
			}
			gotBefore := gen.BeforeUploadValue{
				MfaRequired:    types.BoolNull(),
				UserPrompt____: types.ObjectNull(gen.UserPrompt____Value{}.AttributeTypes(ctx)),
			}
			if !gotUpload.BeforeUpload.IsNull() && !gotUpload.BeforeUpload.IsUnknown() {
				gotBefore, d = gen.NewBeforeUploadValue(beforeTypes, gotUpload.BeforeUpload.Attributes())
				diags.Append(d...)
				if d.HasError() {
					return got
				}
			}

			if kept, ok := keepOmittedBeforeUpload(gotBefore, plannedBefore); ok { // the acutal code which keeps the omitted values
				keptBlock, d := gen.NewBeforeUploadValue(beforeTypes, map[string]attr.Value{
					"mfa_required": kept.MfaRequired,
					"user_prompt":  kept.UserPrompt____,
				})
				diags.Append(d...)
				keptObject, d2 := keptBlock.ToObjectValue(ctx)
				diags.Append(d2...)
				if d.HasError() || d2.HasError() {
					return got
				}
				uploadAttrs := gotProtection.FileUpload.Attributes()
				uploadAttrs["before_upload"] = keptObject
				upload, d := types.ObjectValue(uploadTypes, uploadAttrs)
				diags.Append(d...)
				if d.HasError() {
					return got
				}
				protectionAttrs["file_upload"] = upload
			}
		}
	}

	protection, d := types.ObjectValue(protectionTypes, protectionAttrs)
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	gotObject, d := got.ToObjectValue(ctx)
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	dataControlsAttrs := gotObject.Attributes()
	dataControlsAttrs["file_protection"] = protection
	kept, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsAttrs)
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	return kept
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
