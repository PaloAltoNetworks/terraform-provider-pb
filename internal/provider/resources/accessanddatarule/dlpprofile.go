// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import "encoding/json"

// Written as "dlpProfileId": "<id>", read back as "dlpProfile": {id, name}.
// dlp_profile_id is the only schema attribute, so the read form collapses into
// it at decode, as shared.EntityRefs does for read-expanded id lists.
type DlpProfileRef struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

// An explicit dlpProfileId wins: that is the field the schema maps.
func (d *DataControls) UnmarshalJSON(b []byte) error {
	type plain DataControls // avoids recursing into this method
	var v plain
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*d = DataControls(v)

	if d.DlpProfileId == nil && d.DlpProfile != nil && d.DlpProfile.Id != "" {
		id := d.DlpProfile.Id
		d.DlpProfileId = &id
	}
	return nil
}
