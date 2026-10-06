// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import "encoding/json"

// The EDLP profile is written as an id and read back as an object:
//
//	write   "dlpProfileId": "11995009"
//	read    "dlpProfile": {"id": "11995009", "name": "Healthcare"}
//
// dlp_profile_id is the only schema attribute, so the read form is collapsed
// into it at decode, as shared.EntityRefs does for read-expanded id lists.

// DlpProfileRef is the expanded profile; only the id reaches Terraform.
type DlpProfileRef struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

// UnmarshalJSON folds dlpProfile into dlpProfileId. An explicit dlpProfileId
// wins, since that is the field the schema maps.
func (d *DataControls) UnmarshalJSON(b []byte) error {
	type plain DataControls // avoids recursing back into this method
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
