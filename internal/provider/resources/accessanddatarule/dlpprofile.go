// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import "encoding/json"

// Written as "profileId": "<id>", read back as "profile": {id, name}.
// profile_id is the only schema attribute, so the read form collapses into
// it at decode, as shared.EntityRefs does for read-expanded id lists.
type DlpProfileRef struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

// An explicit profileId wins: that is the field the schema maps.
func (d *Dlp) UnmarshalJSON(b []byte) error {
	type plain Dlp // avoids recursing into this method
	var v plain
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*d = Dlp(v)

	if d.ProfileId == nil && d.Profile != nil && d.Profile.Id != "" {
		id := d.Profile.Id
		d.ProfileId = &id
	}
	return nil
}
