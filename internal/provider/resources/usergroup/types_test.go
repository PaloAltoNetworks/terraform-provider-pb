// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"encoding/json"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
)

func TestResponse_decodesRecordedGroup(t *testing.T) {
	t.Parallel()

	var got Response
	if err := json.Unmarshal([]byte(recordedResponse), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	for field, pair := range map[string][2]string{
		"id":          {got.Id, "0UG01KTSYH5BVXJK935KHVYC413VT"},
		"name":        {got.Name, "DL John Doe - All"},
		"provider":    {got.Provider, "sso"},
		"createdAt":   {got.CreatedAt, "2026-06-10T23:40:24Z"},
		"lastUpdated": {got.LastUpdated, "2026-06-10T23:40:24Z"},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %q, want %q", field, pair[0], pair[1])
		}
	}
	if got.UserIds != nil {
		t.Errorf("UserIds = %v, want nil: members are not part of the group payload", got.UserIds)
	}
}

func TestResponse_neverEncodesMembers(t *testing.T) {
	t.Parallel()

	testkit.AssertBodyJSON(t, Response{Id: "g1", UserIds: []string{"u1"}},
		`{"id":"g1","name":"","provider":"","createdAt":"","lastUpdated":""}`)
}

func TestBody_createShape(t *testing.T) {
	t.Parallel()

	testkit.AssertBodyJSON(t, Body{Name: "devs", UserIds: []string{"u1", "u2"}}, `{"name":"devs","userIds":["u1","u2"]}`)
	testkit.AssertBodyJSON(t, Body{Name: "devs", UserIds: []string{}}, `{"name":"devs","userIds":[]}`)
}

func TestUpdateBody_shape(t *testing.T) {
	t.Parallel()

	body := UpdateBody{Users: []MemberChange{{UserId: "u1", Action: ActionAdd}, {UserId: "u2", Action: ActionRemove}}}
	testkit.AssertBodyJSON(t, body, `{"users":[{"userId":"u1","action":"add"},{"userId":"u2","action":"remove"}]}`)

	name := "renamed"
	testkit.AssertBodyJSON(t, UpdateBody{Name: &name}, `{"name":"renamed"}`)
	testkit.AssertBodyJSON(t, UpdateBody{Name: &name, Users: body.Users}, `{"name":"renamed","users":[{"userId":"u1","action":"add"},{"userId":"u2","action":"remove"}]}`)

	if !(UpdateBody{}).Empty() || (UpdateBody{Name: &name}).Empty() || (UpdateBody{Users: body.Users}).Empty() {
		t.Error("Empty must be true only when neither name nor users is set")
	}
}

func TestMembersPage_decodesRecordedPage(t *testing.T) {
	t.Parallel()

	var got membersPage
	if err := json.Unmarshal([]byte(recordedMembersPage), &got); err != nil {
		t.Fatalf("decoding: %v", err)
	}

	if len(got.Data) != 2 || got.Data[0].Id != "0UR01KTSYH85Z17E7VJ31D49R1J93" || got.Data[1].Id != "0UR01KTSYH85Z17E7VJ31D721QERK" {
		t.Errorf("data = %+v, want the two recorded user ids", got.Data)
	}
	if !got.PageInfo.HasNextPage || got.PageInfo.Cursor == nil || *got.PageInfo.Cursor != "gaFpvTBVUjAxS1RTWUg4NVoxN0U3VkozMUQ3MjFRRVJL" {
		t.Errorf("pageInfo = %+v, want hasNextPage with the recorded cursor", got.PageInfo)
	}
}
