// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package user

// Response is the GET /v1/users/{id} body, and one row of the list. Only the attributes in the schema are decoded, plus provider.
type Response struct {
	Id                string      `json:"id"`
	Email             string      `json:"email"`
	Name              string      `json:"name"`
	Status            string      `json:"status"`
	ExternalId        string      `json:"externalId"`
	ProfilePictureURL string      `json:"profilePictureURL"`
	DeviceIds         []string    `json:"deviceIds"`
	UserGroups        []UserGroup `json:"userGroups"`
	// Not in the schema: the several-matches error prints it, as it is what tells users with one email apart.
	Provider string `json:"provider"`
}

type UserGroup struct {
	Id   string `json:"id" tfsdk:"id"`
	Name string `json:"name" tfsdk:"name"`
}

// listPage is one page of GET /v1/users. pageInfo sits beside data, so it is decoded with json.Unmarshal rather than client.Decode, which unwraps data.
type listPage struct {
	Data     []Response `json:"data"`
	PageInfo pageInfo   `json:"pageInfo"`
}

type pageInfo struct {
	HasNextPage bool    `json:"hasNextPage"`
	Cursor      *string `json:"cursor"`
}
