// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared_test

import (
	"strings"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

func TestPolicyManagementDefaultsToPolicy(t *testing.T) {
	c := client.New("https://example.test", "token")
	for _, policyType := range []string{shared.PolicyAccessAndData, shared.PolicySignIn, shared.PolicySecurity, shared.PolicyCustomization} {
		if got := shared.PolicyManagementOf(c, policyType); got != shared.ManagePolicy {
			t.Errorf("%s: got %q", policyType, got)
		}
	}
}

func TestPolicyManagementIsPerPolicyTypeAndPerClient(t *testing.T) {
	a, b := client.New("https://a.test", "token"), client.New("https://b.test", "token")
	shared.SetPolicyManagement(a, map[string]string{shared.PolicySignIn: shared.ManageSections})

	if got := shared.PolicyManagementOf(a, shared.PolicySignIn); got != shared.ManageSections {
		t.Errorf("sign-in on a: got %q", got)
	}
	if got := shared.PolicyManagementOf(a, shared.PolicyAccessAndData); got != shared.ManagePolicy {
		t.Errorf("a type that is not set stays on policy: got %q", got)
	}
	if got := shared.PolicyManagementOf(b, shared.PolicySignIn); got != shared.ManagePolicy {
		t.Errorf("another provider instance must not see it: got %q", got)
	}

	shared.SetPolicyManagement(a, nil)
	if got := shared.PolicyManagementOf(a, shared.PolicySignIn); got != shared.ManagePolicy {
		t.Errorf("setting again replaces what was set: got %q", got)
	}
}

func TestRequirePolicyManagement(t *testing.T) {
	c := client.New("https://example.test", "token")
	shared.SetPolicyManagement(c, map[string]string{shared.PolicySignIn: shared.ManageSections})

	for name, tc := range map[string]struct {
		policyType, want string
		wantErr          string
	}{
		"a policy resource under policy":      {shared.PolicyAccessAndData, shared.ManagePolicy, ""},
		"a section resource under sections":   {shared.PolicySignIn, shared.ManageSections, ""},
		"a section resource under policy":     {shared.PolicyAccessAndData, shared.ManageSections, `policy_management = { access_and_data = "sections" }`},
		"a policy resource under sections":    {shared.PolicySignIn, shared.ManagePolicy, `policy_management = { sign_in = "policy" }`},
		"a section resource names its policy": {shared.PolicySecurity, shared.ManageSections, "pb_security_policy"},
	} {
		t.Run(name, func(t *testing.T) {
			d := shared.RequirePolicyManagement(c, tc.policyType, tc.want, "pb_x.y")
			checkDiags(t, d, tc.wantErr)
			if tc.wantErr != "" && !strings.Contains(summaries(d.Errors()), "pb_x.y") {
				t.Errorf("the error must name the resource: %s", summaries(d.Errors()))
			}
		})
	}

	if d := shared.RequirePolicyManagement(nil, shared.PolicyAccessAndData, shared.ManageSections, "pb_x.y"); d.HasError() {
		t.Errorf("a plan before configuration has no client and must pass: %v", d)
	}
}

func TestClaimPolicyFailsOnlyOnTwoContradictingOwners(t *testing.T) {
	c := client.New("https://example.test", "token")

	if other := shared.ClaimPolicy(c, shared.PolicyAccessAndData, "list-a", "pb_access_and_data_policy.one"); other != "" {
		t.Errorf("the first claim has no other: %q", other)
	}
	if other := shared.ClaimPolicy(c, shared.PolicyAccessAndData, "list-a", "pb_access_and_data_policy.one"); other != "" {
		t.Errorf("a re-plan of the same resource is not a second resource: %q", other)
	}
	if other := shared.ClaimPolicy(c, shared.PolicyAccessAndData, "list-b", "pb_access_and_data_policy.two"); other != "pb_access_and_data_policy.one" {
		t.Errorf("a second owner must see the first: %q", other)
	}
	if other := shared.ClaimPolicy(c, shared.PolicySignIn, "list-b", "pb_sign_in_policy.two"); other != "" {
		t.Errorf("another policy type is independent: %q", other)
	}
	if other := shared.ClaimPolicy(nil, shared.PolicyAccessAndData, "x", "y"); other != "" {
		t.Errorf("no client, nothing to claim: %q", other)
	}
}
