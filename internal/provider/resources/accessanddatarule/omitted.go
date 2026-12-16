// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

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

// mergeBeforeFileActions fills what the GET leaves out of before_download and before_upload from the plan
// (or prior state). With {mfa_required = false} as all it holds, the GET drops the whole block, which is
// also what it returns when the block is unset. Values the GET returns win, so drift shows; a plan value
// that is still unknown is not copied. TW-61016: the API should return the block as sent.
func mergeBeforeFileActions(ctx context.Context, got, planned gen.DataControlsValue, diags *diag.Diagnostics) gen.DataControlsValue {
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
		downloadAttrs := gotProtection.FileDownload.Attributes()
		downloadAttrs["before_download"] = fillFromPlan(ctx, gotDownload.BeforeDownload, plannedDownload.BeforeDownload, gen.BeforeDownloadValue{}.AttributeTypes(ctx), diags)
		download, d := types.ObjectValue(downloadTypes, downloadAttrs)
		diags.Append(d...)
		if d.HasError() {
			return got
		}
		protectionAttrs["file_download"] = download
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
		uploadAttrs := gotProtection.FileUpload.Attributes()
		uploadAttrs["before_upload"] = fillFromPlan(ctx, gotUpload.BeforeUpload, plannedUpload.BeforeUpload, gen.BeforeUploadValue{}.AttributeTypes(ctx), diags)
		upload, d := types.ObjectValue(uploadTypes, uploadAttrs)
		diags.Append(d...)
		if d.HasError() {
			return got
		}
		protectionAttrs["file_upload"] = upload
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
	merged, d := gen.NewDataControlsValue(gen.DataControlsValue{}.AttributeTypes(ctx), dataControlsAttrs)
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	return merged
}

// fillFromPlan returns the GET's block with every attribute the GET leaves out taken from the planned
// block, unless the plan value is unknown. A planned block that is null or unknown changes nothing.
func fillFromPlan(ctx context.Context, got, planned basetypes.ObjectValue, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if planned.IsNull() || planned.IsUnknown() {
		return got
	}
	gotAttrs := got.Attributes()
	plannedAttrs := planned.Attributes()
	merged := map[string]attr.Value{}
	for name, attrType := range attrTypes {
		if value, ok := gotAttrs[name]; ok && !value.IsNull() {
			merged[name] = value
			continue
		}
		if value, ok := plannedAttrs[name]; ok && !value.IsUnknown() {
			merged[name] = value
			continue
		}
		null, err := attrType.ValueFromTerraform(ctx, tftypes.NewValue(attrType.TerraformType(ctx), nil))
		if err != nil {
			diags.AddError("Could not merge the planned value", err.Error())
			return got
		}
		merged[name] = null
	}
	block, d := types.ObjectValue(attrTypes, merged)
	diags.Append(d...)
	if d.HasError() {
		return got
	}
	return block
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
