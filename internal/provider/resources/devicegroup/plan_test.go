// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_device_group"
)

// plannedFor runs ModifyPlan if the resource has one, so the test keeps guarding the plan if one is added later.
func plannedFor(t *testing.T, prior, planned gen.DeviceGroupModel) gen.DeviceGroupModel {
	t.Helper()
	resp := resource.ModifyPlanResponse{Plan: planOf(t, planned)}
	if mp, ok := any(&Resource{}).(resource.ResourceWithModifyPlan); ok {
		mp.ModifyPlan(context.Background(), resource.ModifyPlanRequest{State: stateOf(t, prior), Plan: planOf(t, planned)}, &resp)
	}
	if resp.Diagnostics.HasError() {
		t.Fatalf("ModifyPlan: %s", errorText(resp.Diagnostics))
	}
	var m gen.DeviceGroupModel
	if d := resp.Plan.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("reading plan: %v", d)
	}
	return m
}

func TestPlan_removingAttributesPlansNull(t *testing.T) {
	t.Parallel()
	prior := group("dg1", "laptops", plannedAttributes(t, `{"screenLock":{"enabled":true,"negate":false}}`))

	got := plannedFor(t, prior, group("dg1", "laptops", gen.NewAttributesValueNull()))

	if !got.Attributes.IsNull() {
		t.Errorf("planned attributes = %v, want null so the PUT disables every check", got.Attributes)
	}
}

func TestPlan_configuredAttributesAreLeftAsConfigured(t *testing.T) {
	t.Parallel()
	prior := group("dg1", "laptops", plannedAttributes(t, `{"screenLock":{"enabled":true,"negate":false}}`))
	planned := plannedAttributes(t, screenLockAndDisabledFirewall)

	got := plannedFor(t, prior, group("dg1", "laptops", planned))

	assertAttributesEqual(t, got.Attributes, planned)
}
