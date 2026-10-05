// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import "encoding/json"

// The EDLP data profile is written as an id and read back as an object:
//
//	write   "dlpProfileId": "11995009"
//	read    "dlpProfile": {"id": "11995009", "name": "Healthcare"}
//
// dlp_profile_id is the only schema attribute, so the read form is collapsed
// into it here rather than handled in state.go — the same approach
// shared.EntityRefs takes for read-expanded id lists, and for the same reason:
// with the decoded value matching the schema, the state conversion stays a
// plain reflection over the tfsdk tags.
//
// The attribute is write-only to the API and plain Optional in the schema, so
// without this a configured dlp_profile_id would read back null and the apply
// would fail with "Provider produced inconsistent result after apply".

// DlpProfileRef is the expanded profile the read returns. Both fields are
// required by the spec; only the id reaches Terraform.
type DlpProfileRef struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

// UnmarshalJSON decodes dataControls and folds dlpProfile into dlpProfileId.
//
// An explicit dlpProfileId wins: the API is documented to return one form or
// the other, and a payload carrying both is answered by taking the field the
// schema actually maps.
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
