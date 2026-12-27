// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

// Body is the POST payload. Plain Go types only — a framework type here
// marshals as its internal struct and the API rejects it. UserIds has no
// omitempty: the spec requires the field, so an empty group sends [] rather
// than leaving it out.
type Body struct {
	Name    string   `json:"name"`
	UserIds []string `json:"userIds"`
}

const (
	ActionAdd    = "add"
	ActionRemove = "remove"
)

// MemberChange is one entry of the PUT payload. The API treats adding an
// existing member and removing a non-member as no-ops.
type MemberChange struct {
	UserId string `json:"userId"`
	Action string `json:"action"`
}

// UpdateBody is the PUT payload. Both fields are optional, but a body with
// neither is a 400, so callers send it only when Empty is false. Omitting Users
// leaves the members alone.
type UpdateBody struct {
	Name  *string        `json:"name,omitempty"`
	Users []MemberChange `json:"users,omitempty"`
}

// Empty reports whether the body changes nothing.
func (b UpdateBody) Empty() bool { return b.Name == nil && len(b.Users) == 0 }

// Response is the group GET body. It carries no member list: UserIds is filled
// by API.Read from GET /v1/user-groups/{id}/members and never appears on the wire.
type Response struct {
	Id          string   `json:"id"`
	Name        string   `json:"name"`
	Provider    string   `json:"provider"`
	CreatedAt   string   `json:"createdAt"`
	LastUpdated string   `json:"lastUpdated"`
	UserIds     []string `json:"-"`
}

type member struct {
	Id string `json:"id"`
}

type pageInfo struct {
	HasNextPage bool    `json:"hasNextPage"`
	Cursor      *string `json:"cursor"`
}

// membersPage is one page of GET /v1/user-groups/{id}/members. pageInfo sits beside data, so it is
// decoded with json.Unmarshal rather than client.Decode, which unwraps data.
type membersPage struct {
	Data     []member `json:"data"`
	PageInfo pageInfo `json:"pageInfo"`
}

// listPage is one page of GET /v1/user-groups, read only to look a group up by name. Decoded with json.Unmarshal for the same reason as membersPage.
type listPage struct {
	Data     []listedGroup `json:"data"`
	PageInfo pageInfo      `json:"pageInfo"`
}

type listedGroup struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}
