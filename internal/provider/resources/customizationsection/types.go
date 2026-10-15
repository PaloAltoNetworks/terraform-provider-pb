// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

// Body is the SectionPatchRequest, which is additionalProperties:false — a
// server-owned field sent back is a 400, not a field the API ignores.
type Body struct {
	Name string `json:"name"`
}

// Response is the SectionDetailed the GET returns. priority and metadata are
// ignored in generator_config.yml, so nothing decodes them.
type Response struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}
