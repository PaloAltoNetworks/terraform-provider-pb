// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import "encoding/json"

// mfaRequired is returned only when true, so absence means false. Without
// restoring it the apply fails with "was cty.False, but now null".
//
// access is the odd one: a standard rule echoes it, a pre-login rule drops it,
// because those cannot carry access controls at all.

func restoreMfaRequired(value **bool) {
	if *value == nil {
		mfaRequired := false
		*value = &mfaRequired
	}
}

func (a *Access) UnmarshalJSON(data []byte) error {
	type plain Access // avoids recursing back into this method
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*a = Access(v)
	restoreMfaRequired(&a.MfaRequired)
	return nil
}

func (b *BeforeFileAction) UnmarshalJSON(data []byte) error {
	type plain BeforeFileAction
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*b = BeforeFileAction(v)
	restoreMfaRequired(&b.MfaRequired)
	return nil
}

func (f *FormLoginControl) UnmarshalJSON(data []byte) error {
	type plain FormLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*f = FormLoginControl(v)
	restoreMfaRequired(&f.MfaRequired)
	return nil
}

func (p *PasskeyLoginControl) UnmarshalJSON(data []byte) error {
	type plain PasskeyLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*p = PasskeyLoginControl(v)
	restoreMfaRequired(&p.MfaRequired)
	return nil
}

func (s *SocialLoginControl) UnmarshalJSON(data []byte) error {
	type plain SocialLoginControl
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*s = SocialLoginControl(v)
	restoreMfaRequired(&s.MfaRequired)
	return nil
}
