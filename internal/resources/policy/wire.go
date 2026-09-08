// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package policy holds what the four policy-rule families (security, sign-in,
// customization, access-and-data) genuinely share: the scope selector, the
// section reference, the placement directive, and the listing endpoint.
//
// It sits under internal/resources rather than internal/core because none of it
// is framework — it is this API's domain model. Anything here is used by at
// least two resource packages; a shape used by one belongs in that package.
package policy

import (
	"encoding/json"
)

// IDResponse is the {id} body the rule create endpoints return. Create responses
// carry nothing else, which is why the engine always re-reads.
type IDResponse struct {
	Id string `json:"id"`
}

// EntityRefs is a []string that decodes both an id-string array and the API's
// read-expanded form ({id,name,...} objects), collapsing both to ids.
//
// The API accepts entity references as id strings on write but read-expands them
// on GET. A tolerant UnmarshalJSON keeps the attributes fully typed with no
// separate rewriting pass.
type EntityRefs []string

func (e *EntityRefs) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || string(b) == "null" {
		*e = nil
		return nil
	}
	// Try id strings first.
	var ids []string
	if err := json.Unmarshal(b, &ids); err == nil {
		*e = ids
		return nil
	}
	// Fall back to read-expanded objects.
	var objs []struct {
		Id string `json:"id"`
	}
	if err := json.Unmarshal(b, &objs); err != nil {
		return err
	}
	out := make([]string, 0, len(objs))
	for _, o := range objs {
		out = append(out, o.Id)
	}
	*e = out
	return nil
}

// Decode unmarshals a response body, unwrapping the {data: ...} envelope some
// endpoints use and others do not.
func Decode(raw []byte, into any) error {
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && len(envelope.Data) > 0 {
		return json.Unmarshal(envelope.Data, into)
	}
	return json.Unmarshal(raw, into)
}
