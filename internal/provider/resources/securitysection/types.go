// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securitysection

type Body struct {
	Name string `json:"name"`
}

type Response struct {
	Id       string `json:"id"`
	Name     string `json:"name"`
	Priority int64  `json:"priority"`
}
