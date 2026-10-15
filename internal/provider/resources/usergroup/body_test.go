// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// The payload is asserted as JSON rather than as a Go struct, because the
// mistakes worth catching are mistakes in the encoding: a framework type left in
// the body marshals as its internal struct, a nil slice encodes as null where
// the API requires [], and a json tag that does not match the API's camelCase is
// silently dropped.
func TestBodyFromPlan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		plan gen.UserGroupModel
		want string
	}{
		{
			name: "members are sorted so the payload is stable",
			plan: gen.UserGroupModel{Name: types.StringValue("devs"), UserIds: idSet("u2", "u1")},
			want: `{"name":"devs","userIds":["u1","u2"]}`,
		},
		{
			name: "omitted user_ids sends an empty list, not null and not absent",
			plan: gen.UserGroupModel{Name: types.StringValue("devs"), UserIds: types.SetNull(types.StringType)},
			want: `{"name":"devs","userIds":[]}`,
		},
		{
			name: "configured as [] sends an empty list",
			plan: gen.UserGroupModel{Name: types.StringValue("devs"), UserIds: idSet()},
			want: `{"name":"devs","userIds":[]}`,
		},
		{
			name: "an unknown user_ids is treated as unconfigured",
			plan: gen.UserGroupModel{Name: types.StringValue("devs"), UserIds: types.SetUnknown(types.StringType)},
			want: `{"name":"devs","userIds":[]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var diags diag.Diagnostics
			body := BodyFromPlan(context.Background(), tc.plan, &diags)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", diags)
			}
			testkit.AssertBodyJSON(t, body, tc.want)
		})
	}
}

func TestUpdateBodyFromPlan(t *testing.T) {
	t.Parallel()

	null := types.SetNull(types.StringType)

	for _, tc := range []struct {
		name         string
		plan, state  types.Set
		want         string
		wantNoChange bool
	}{
		{
			name:  "add only",
			state: idSet("u1"),
			plan:  idSet("u1", "u3", "u2"),
			want:  `{"users":[{"userId":"u2","action":"add"},{"userId":"u3","action":"add"}]}`,
		},
		{
			name:  "remove only",
			state: idSet("u1", "u2", "u3"),
			plan:  idSet("u2"),
			want:  `{"users":[{"userId":"u1","action":"remove"},{"userId":"u3","action":"remove"}]}`,
		},
		{
			name:  "mixed sends the adds first, so a sole member can be swapped in one request",
			state: idSet("u1"),
			plan:  idSet("u2"),
			want:  `{"users":[{"userId":"u2","action":"add"},{"userId":"u1","action":"remove"}]}`,
		},
		{
			name:         "no change sends nothing, because an empty PUT is a 400",
			state:        idSet("u1", "u2"),
			plan:         idSet("u2", "u1"),
			wantNoChange: true,
		},
		{
			name:         "null on both sides is no change",
			state:        null,
			plan:         null,
			wantNoChange: true,
		},
		{
			name:         "null and [] are the same empty group",
			state:        null,
			plan:         idSet(),
			wantNoChange: true,
		},
		{
			name:  "filling an empty group adds every member",
			state: null,
			plan:  idSet("u1"),
			want:  `{"users":[{"userId":"u1","action":"add"}]}`,
		},
		{
			name:         "an unknown plan value changes nothing",
			state:        idSet("u1"),
			plan:         types.SetUnknown(types.StringType),
			wantNoChange: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var diags diag.Diagnostics
			body := UpdateBodyFromPlan(context.Background(),
				gen.UserGroupModel{UserIds: tc.plan}, gen.UserGroupModel{UserIds: tc.state}, &diags)
			if diags.HasError() {
				t.Fatalf("unexpected diagnostics: %v", diags)
			}

			if tc.wantNoChange {
				if len(body.Users) != 0 {
					t.Errorf("Users = %+v, want no changes", body.Users)
				}
				return
			}
			testkit.AssertBodyJSON(t, body, tc.want)
		})
	}
}
