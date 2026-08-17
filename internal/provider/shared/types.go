// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package shared holds cross-resource helpers and shared wire models.
package shared

import (
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// IDResponse is the {id} body policy rule create endpoints return.
type IDResponse struct {
	Id string `json:"id"`
}

// RuleSection is the {id,name} object shared by policy rule GET responses
// for their section (and structurally policy_profile, control_set, etc.).
type RuleSection struct {
	Id   *string `json:"id"`
	Name *string `json:"name"`
}

// EntityRefs is a []string that decodes both an id-string array and the API's
// read-expanded form ({id,name,...} objects), collapsing both to ids. The API
// accepts entity references as id strings on write but read-expands them on GET.
// A tolerant UnmarshalJSON keeps attributes fully typed with no separate
// rewriting pass.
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

// StringList converts a []string to a types.List of strings, or null if nil.
func StringList(strs []string) types.List {
	if strs == nil {
		return types.ListNull(types.StringType)
	}
	vals := make([]attr.Value, len(strs))
	for i, s := range strs {
		vals[i] = types.StringValue(s)
	}
	return types.ListValueMust(types.StringType, vals)
}

// Decode unmarshals JSON bytes into a typed value, handling the {data:...} envelope.
func Decode(raw []byte, into any) error {
	// Some endpoints return {data: ...}, others return the object directly.
	// Try the envelope first; if it fails, try direct decode.
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && len(envelope.Data) > 0 {
		return json.Unmarshal(envelope.Data, into)
	}
	return json.Unmarshal(raw, into)
}
