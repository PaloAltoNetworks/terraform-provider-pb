// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import "encoding/json"

// GET emits these three lists as [] when unset; the server never stores an empty list, so [] decodes as nil, which reflects to null.

func (v *WindowsVersion) UnmarshalJSON(b []byte) error {
	type plain WindowsVersion // avoids recursing into this method
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*v = WindowsVersion(p)
	v.Editions = nilIfEmpty(v.Editions)
	return nil
}

func (v *RegKey) UnmarshalJSON(b []byte) error {
	type plain RegKey // avoids recursing into this method
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*v = RegKey(p)
	v.Values = nilIfEmpty(v.Values)
	return nil
}

func (v *ManufacturerVendor) UnmarshalJSON(b []byte) error {
	type plain ManufacturerVendor // avoids recursing into this method
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*v = ManufacturerVendor(p)
	v.Models = nilIfEmpty(v.Models)
	return nil
}

func nilIfEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}
