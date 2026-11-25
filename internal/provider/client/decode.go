// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package client

import "encoding/json"

// IDResponse is the {id} body a create endpoint returns when it carries nothing
// else. It is why the resource engine always re-reads after a create.
type IDResponse struct {
	Id string `json:"id"`
}

// DryRunSentinelID is the id a dry-run POST returns, since no real id exists yet.
const DryRunSentinelID = "<computed>"

// DryRunQuery turns a rule POST or PUT into a dry run: the server validates and resolves the rule
// and returns it without saving it.
const DryRunQuery = "?dryRun=true"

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
