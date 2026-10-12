// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

// Body is the POST/PUT payload. Plain Go types only — a framework type here
// marshals as its internal struct and the API rejects it.
//
// TODO: the request fields. Optional ones are pointers, so "not configured"
// stays distinct from "set to the zero value".
type Body struct {
	Name string `json:"name"`
}

// Response is the GET body.
//
// TODO: the fields the API returns. Anything it accepts and never returns goes
// in Body only, plus ImportIgnores in resource.go.
type Response struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}
