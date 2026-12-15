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
		c.DataIn = &ClipboardControlOptions{Active: false} // TW-<>: clipboard.dataIn omitted when inactive
	}
	if c.DataOut == nil {
		c.DataOut = &ClipboardControlOptions{Active: false} // TW-<>: clipboard.dataOut omitted when inactive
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
	falseIfMissing(&f.MfaRequired)             // TW-<>: formLogin.mfaRequired omitted when false
	falseIfMissing(&f.AccountProtection)       // TW-<>: formLogin.accountProtection omitted when false
	falseIfMissing(&f.SharedAccountProtection) // TW-<>: formLogin.sharedAccountProtection omitted when false
	return nil
}

func (p *PasskeyLoginControl) UnmarshalJSON(data []byte) error {
	type plain PasskeyLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*p = PasskeyLoginControl(v)
	falseIfMissing(&p.MfaRequired) // TW-<>: passkeyLogin.mfaRequired omitted when false
	return nil
}

func (s *SocialLoginControl) UnmarshalJSON(data []byte) error {
	type plain SocialLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*s = SocialLoginControl(v)
	falseIfMissing(&s.MfaRequired) // TW-<>: socialLogin.mfaRequired omitted when false
	return nil
}

func (t *Tracking) UnmarshalJSON(data []byte) error {
	type plain Tracking
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*t = Tracking(v)
	falseIfMissing(&t.DataSnippet)     // TW-51908: tracking.dataSnippet omitted when false
	falseIfMissing(&t.EvidenceStorage) // TW-51908: tracking.evidenceStorage omitted when false
	// At "on" a missing value is the server default, true, which the response does return.
	if t.LogLevel == "off" || t.LogLevel == "enhanced" {
		falseIfMissing(&t.ShouldLogQueryParams) // TW-51908: tracking.shouldLogQueryParams omitted unless logLevel is on
	}
	return nil
}

// A pre-login rule rejects these even as false, so a restored false must not reach the plan.
func (r *Response) UnmarshalJSON(data []byte) error {
	type plain Response
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*r = Response(v)
	if r.AuthenticationState != nil && *r.AuthenticationState == "unauthenticated" {
		if r.Tracking != nil {
			r.Tracking.DataSnippet = nil
			r.Tracking.EvidenceStorage = nil
		}
		if r.Access != nil {
			r.Access.MfaRequired = nil
		}
	}
	return nil
}

// keepOpenInPrismaBrowserWithoutRedirect covers the one gap a decode cannot: for
// redirectToPrismaBrowser = false the GET drops the whole openInPrismaBrowser block, which is also
// what it returns when the block is unset. So the configured block is kept, and only when it holds
// nothing else, so anything more the server drops still fails the apply. TW-<>: the API should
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
