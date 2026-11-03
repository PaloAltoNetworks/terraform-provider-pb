// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import "encoding/json"

// Some booleans are returned only when true, so absence means false. Without
// restoring them the apply fails with "was cty.False, but now null".
//
// Which ones is not predictable from the spec — most booleans in this API do
// echo false. These were found by sending every one of them as false and
// comparing the read. access.mfaRequired is the odd case: a standard rule
// echoes it and a pre-login rule drops it, because those cannot carry access
// controls at all.

func restoreFalse(value **bool) {
	if *value == nil {
		falseValue := false
		*value = &falseValue
	}
}

func (a *Access) UnmarshalJSON(data []byte) error {
	type plain Access // avoids recursing back into this method
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*a = Access(v)
	restoreFalse(&a.MfaRequired)
	return nil
}

func (b *BeforeFileAction) UnmarshalJSON(data []byte) error {
	type plain BeforeFileAction
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*b = BeforeFileAction(v)
	restoreFalse(&b.MfaRequired)
	return nil
}

func (f *FormLoginControl) UnmarshalJSON(data []byte) error {
	type plain FormLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*f = FormLoginControl(v)
	restoreFalse(&f.MfaRequired)
	restoreFalse(&f.AccountProtection)
	restoreFalse(&f.SharedAccountProtection)
	return nil
}

func (p *PasskeyLoginControl) UnmarshalJSON(data []byte) error {
	type plain PasskeyLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*p = PasskeyLoginControl(v)
	restoreFalse(&p.MfaRequired)
	return nil
}

func (s *SocialLoginControl) UnmarshalJSON(data []byte) error {
	type plain SocialLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*s = SocialLoginControl(v)
	restoreFalse(&s.MfaRequired)
	return nil
}

func (n *NonWebAPI) UnmarshalJSON(data []byte) error {
	type plain NonWebAPI
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*n = NonWebAPI(v)
	restoreFalse(&n.AllowManualConnection)
	return nil
}

func (o *OpenInPrismaBrowser) UnmarshalJSON(data []byte) error {
	type plain OpenInPrismaBrowser
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*o = OpenInPrismaBrowser(v)
	restoreFalse(&o.RedirectToPrismaBrowser)
	return nil
}

func (t *Tracking) UnmarshalJSON(data []byte) error {
	type plain Tracking
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*t = Tracking(v)
	restoreFalse(&t.DataSnippet)
	restoreFalse(&t.EvidenceStorage)
	return nil
}

// A pre-login rule rejects dataSnippet and evidenceStorage even as false, so the
// false restored above must not reach state, or generated config could never apply.
func (r *Response) UnmarshalJSON(data []byte) error {
	type plain Response
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*r = Response(v)
	if r.AuthenticationState != nil && *r.AuthenticationState == "unauthenticated" && r.Tracking != nil {
		r.Tracking.DataSnippet = nil
		r.Tracking.EvidenceStorage = nil
	}
	return nil
}
