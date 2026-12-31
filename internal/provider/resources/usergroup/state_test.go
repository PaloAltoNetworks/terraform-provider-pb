// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_user_group"
)

// Recorded GETs, kept verbatim so the decoding is exercised too. Trimming them
// to the fields the tests assert would hide a json tag that does not match the
// API. Captured from staging on 2026-10-14; the member page is cut to two users
// and their names and emails are masked.
const recordedResponse = `{
  "id": "0UG01KTSYH5BVXJK935KHVYC413VT",
  "name": "DL John Doe - All",
  "lastUpdated": "2026-06-10T23:40:24Z",
  "createdAt": "2026-06-10T23:40:24Z",
  "provider": "sso"
}`

const recordedMembersPage = `{
  "data": [
    {"id": "0UR01KTSYH85Z17E7VJ31D49R1J93", "name": "masked", "email": "masked", "provider": "sso", "status": "active"},
    {"id": "0UR01KTSYH85Z17E7VJ31D721QERK", "name": "masked", "email": "masked", "provider": "sso", "status": "active"}
  ],
  "pageInfo": {"hasNextPage": true, "cursor": "gaFpvTBVUjAxS1RTWUg4NVoxN0U3VkozMUQ3MjFRRVJL", "totalCount": 9}
}`

func decodeResponse(t *testing.T) Response {
	t.Helper()
	var api Response
	if err := json.Unmarshal([]byte(recordedResponse), &api); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	return api
}

func idSet(ids ...string) types.Set {
	elems := make([]attr.Value, len(ids))
	for i, id := range ids {
		elems[i] = types.StringValue(id)
	}
	return types.SetValueMust(types.StringType, elems)
}

func TestStateFromAPI(t *testing.T) {
	t.Parallel()

	nullSet := types.SetNull(types.StringType)

	for _, tc := range []struct {
		name    string
		members []string
		current gen.UserGroupModel
		want    types.Set
	}{
		{
			name:    "members become the set whatever order the API returns",
			members: []string{"u2", "u1"},
			current: gen.UserGroupModel{UserIds: idSet("u1", "u2")},
			want:    idSet("u1", "u2"),
		},
		{
			name:    "an empty group reads as an empty set when the prior value is null",
			current: gen.UserGroupModel{UserIds: nullSet},
			want:    idSet(),
		},
		{
			name:    "an empty group stays empty when user_ids was configured as []",
			current: gen.UserGroupModel{UserIds: idSet()},
			want:    idSet(),
		},
		{
			name:    "an empty group reads as an empty set after import, where there is no prior value",
			current: gen.UserGroupModel{},
			want:    idSet(),
		},
		{
			name:    "an unknown prior value never reaches state",
			current: gen.UserGroupModel{UserIds: types.SetUnknown(types.StringType)},
			want:    idSet(),
		},
		{
			name:    "membership the API holds overwrites a different one in state, so drift shows",
			members: []string{"u2"},
			current: gen.UserGroupModel{UserIds: idSet("u1")},
			want:    idSet("u2"),
		},
		{
			name:    "members added outside Terraform show up even when user_ids was omitted",
			members: []string{"u1"},
			current: gen.UserGroupModel{UserIds: nullSet},
			want:    idSet("u1"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			api := decodeResponse(t)
			api.UserIds = tc.members
			tc.current.Name = types.StringValue("stale name")

			var diags diag.Diagnostics
			got := StateFromAPI(context.Background(), api, tc.current, &diags)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", diags)
			}

			if got.Id.ValueString() != "0UG01KTSYH5BVXJK935KHVYC413VT" {
				t.Errorf("id = %q, want the recorded group id", got.Id.ValueString())
			}
			if got.Name.ValueString() != "DL John Doe - All" {
				t.Errorf("name = %q, want the API's name over the stale one in current", got.Name.ValueString())
			}
			if !got.UserIds.Equal(tc.want) {
				t.Errorf("user_ids = %s, want %s", got.UserIds, tc.want)
			}
		})
	}
}
