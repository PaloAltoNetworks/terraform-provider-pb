// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import "encoding/json"

// UnmarshalJSON restores the mfaRequired the API drops. It is returned only
// when true, so absence means false — and the schema's booldefault makes the
// plan hold false, which a null read then contradicts.
func (b *BeforeFileAction) UnmarshalJSON(data []byte) error {
	type plain BeforeFileAction // avoids recursing back into this method
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*b = BeforeFileAction(v)

	if b.MfaRequired == nil {
		mfaRequired := false
		b.MfaRequired = &mfaRequired
	}
	return nil
}
