// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

func modifyPlan(t *testing.T, state *gen.UserGroupModel, plan gen.UserGroupModel) resource.ModifyPlanResponse {
	t.Helper()

	req := resource.ModifyPlanRequest{Plan: planOf(t, plan), State: emptyState(t)}
	if state != nil {
		req.State = stateOf(t, *state)
	}
	resp := resource.ModifyPlanResponse{Plan: planOf(t, plan)}
	(&Resource{}).ModifyPlan(context.Background(), req, &resp)
	return resp
}

func TestModifyPlan_rejections(t *testing.T) {
	t.Parallel()

	prior := model("g1", "team", []string{"u1", "u2"})

	for _, tc := range []struct {
		name string
		plan gen.UserGroupModel
		want string
	}{
		{"rename", model("g1", "other", []string{"u1", "u2"}), "name"},
		{"filled to an empty list", model("g1", "team", []string{}), "user_ids"},
		{"filled to omitted", model("g1", "team", nil), "user_ids"},
	} {
		resp := modifyPlan(t, &prior, tc.plan)
		if !resp.Diagnostics.HasError() {
			t.Errorf("%s: no error, want one that names %q", tc.name, tc.want)
			continue
		}
		if got := errorText(resp.Diagnostics); !strings.Contains(got, tc.want) {
			t.Errorf("%s: diagnostics = %q, want it to name %q", tc.name, got, tc.want)
		}
	}
}

func TestModifyPlan_allowed(t *testing.T) {
	t.Parallel()

	unknownName := model("g1", "team", []string{"u1"})
	unknownName.Name = types.StringUnknown()
	unknownIDs := model("g1", "team", []string{"u1"})
	unknownIDs.UserIds = types.SetUnknown(types.StringType)

	unknownElement := model("g1", "team", []string{"u1"})
	unknownElement.UserIds = types.SetValueMust(types.StringType, []attr.Value{types.StringUnknown()})

	filled := model("g1", "team", []string{"u1", "u2"})
	empty := model("g1", "team", nil)
	sole := model("g1", "team", []string{"u1"})

	for _, tc := range []struct {
		name  string
		state *gen.UserGroupModel
		plan  gen.UserGroupModel
	}{
		{"create empty", nil, model("", "team", nil)},
		{"create filled", nil, model("", "team", []string{"u1"})},
		{"no change", &filled, model("g1", "team", []string{"u1", "u2"})},
		{"add and remove members", &filled, model("g1", "team", []string{"u2", "u3"})},
		{"fill an empty group", &empty, model("g1", "team", []string{"u1"})},
		{"swap the sole member", &sole, model("g1", "team", []string{"u2"})},
		{"unknown element in user_ids", &filled, unknownElement},
		{"only unknown elements replace the members", &sole, unknownElement},
		{"empty stays empty as []", &empty, model("g1", "team", []string{})},
		{"empty stays empty as omitted", &empty, model("g1", "team", nil)},
		{"unknown name", &filled, unknownName},
		{"unknown user_ids", &filled, unknownIDs},
	} {
		resp := modifyPlan(t, tc.state, tc.plan)
		if resp.Diagnostics.HasError() {
			t.Errorf("%s: %s", tc.name, errorText(resp.Diagnostics))
		}
	}
}

func TestModifyPlan_destroyIsLeftAlone(t *testing.T) {
	t.Parallel()

	prior := model("g1", "team", []string{"u1"})
	req := resource.ModifyPlanRequest{Plan: emptyPlan(t), State: stateOf(t, prior)}
	resp := resource.ModifyPlanResponse{Plan: emptyPlan(t)}
	(&Resource{}).ModifyPlan(context.Background(), req, &resp)

	if resp.Diagnostics.HasError() {
		t.Errorf("destroy plan: %s", errorText(resp.Diagnostics))
	}
}

func TestModifyPlan_omittedMembersExplainOutOfBandAdds(t *testing.T) {
	t.Parallel()

	prior := model("g1", "team", []string{"u1"})
	resp := modifyPlan(t, &prior, model("g1", "team", nil))

	if got := errorText(resp.Diagnostics); !strings.Contains(got, "outside Terraform") {
		t.Errorf("diagnostics = %q, want it to say the members may have been added outside Terraform", got)
	}
}

func TestModifyPlan_renameErrorNamesTheCurrentName(t *testing.T) {
	t.Parallel()

	prior := model("g1", "team", []string{"u1"})
	resp := modifyPlan(t, &prior, model("g1", "other", []string{"u1"}))

	if got := errorText(resp.Diagnostics); !strings.Contains(got, `"team"`) {
		t.Errorf("diagnostics = %q, want the name the group has now", got)
	}
}
