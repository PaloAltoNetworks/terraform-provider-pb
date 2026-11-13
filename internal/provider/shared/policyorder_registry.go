// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"fmt"
	"sync"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// The policy types, as the API names them in its paths.
const (
	PolicyAccessAndData = "access-and-data"
	PolicySignIn        = "sign-in"
	PolicySecurity      = "security"
	PolicyCustomization = "customization"
)

// The two ways a policy type is managed, set per policy type by the provider's `policy_management`. With "policy" one policy resource owns the whole policy. With "sections" section resources each own one section and there is no policy resource.
const (
	ManagePolicy   = "policy"
	ManageSections = "sections"
)

// policyKeys maps each policy type to its name in `policy_management` and in resource names, for example `access_and_data` in pb_access_and_data_policy.
var policyKeys = map[string]string{
	PolicyAccessAndData: "access_and_data",
	PolicySignIn:        "sign_in",
	PolicySecurity:      "security",
	PolicyCustomization: "customization",
}

// PolicyKey is the policy type's name in `policy_management` and in resource names.
func PolicyKey(policyType string) string { return policyKeys[policyType] }

type claimant struct{ key, display string }

type registry struct {
	mu       sync.Mutex
	modes    map[string]string
	policies map[string]claimant
}

var (
	registriesMu sync.Mutex
	registries   = map[*client.Client]*registry{}
)

// registryFor is the record the resources of one provider instance share, so two provider instances never mix. Every resource is planned on its own but by the same provider process, which is why the checks that span resources record what they saw here. In the apply step Terraform plans only the resources that change, in a fresh process, so the record can be missing entries: a check must fail only on two entries that contradict each other, never on one being absent.
func registryFor(c *client.Client) *registry {
	registriesMu.Lock()
	defer registriesMu.Unlock()
	r := registries[c]
	if r == nil {
		r = &registry{modes: map[string]string{}, policies: map[string]claimant{}}
		registries[c] = r
	}
	return r
}

// SetPolicyManagement records the provider's `policy_management` for the resources of this client, by policy type. A policy type that is not in modes is managed as "policy". It is called from the provider's Configure, which every provider process runs, so unlike a plan entry it is never missing.
func SetPolicyManagement(c *client.Client, modes map[string]string) {
	r := registryFor(c)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.modes = map[string]string{}
	for policyType, mode := range modes {
		if mode != "" {
			r.modes[policyType] = mode
		}
	}
}

// PolicyManagementOf is how the provider is set to manage a policy type.
func PolicyManagementOf(c *client.Client, policyType string) string {
	r := registryFor(c)
	r.mu.Lock()
	defer r.mu.Unlock()
	if mode, ok := r.modes[policyType]; ok {
		return mode
	}
	return ManagePolicy
}

// RequirePolicyManagement fails the plan of a resource that the provider's `policy_management` does not allow for its policy type: a policy resource needs "policy" and a section resource needs "sections". want is the mode the resource needs and display names the resource in the error. A nil client, which a plan before configuration has, passes.
func RequirePolicyManagement(c *client.Client, policyType, want, display string) diag.Diagnostics {
	var d diag.Diagnostics
	if c == nil {
		return d
	}
	got := PolicyManagementOf(c, policyType)
	if got == want {
		return d
	}
	key := PolicyKey(policyType)
	if want == ManageSections {
		d.AddError("Section resources are not allowed here",
			fmt.Sprintf("%s is a section resource, but policy_management.%s is %q, which manages the whole policy with pb_%s_policy. "+
				"That resource deletes any section it does not list. Remove %s, or set policy_management = { %s = %q } in the provider block to manage sections one by one.",
				display, key, got, key, display, key, ManageSections))
		return d
	}
	d.AddError("Policy resources are not allowed here",
		fmt.Sprintf("%s is a policy resource, but policy_management.%s is %q, which manages sections one by one with pb_%s_section. "+
			"Remove %s, or set policy_management = { %s = %q } in the provider block to manage the whole policy.",
			display, key, got, key, display, key, ManagePolicy))
	return d
}

// ClaimPolicy records the policy resource of a policy type and returns the display name of another one that claimed it before, or "". owner tells a re-plan of the same resource from a second resource, so it must be the same for the same resource on every plan.
func ClaimPolicy(c *client.Client, policyType, owner, display string) (other string) {
	if c == nil {
		return ""
	}
	r := registryFor(c)
	r.mu.Lock()
	defer r.mu.Unlock()
	if o, ok := r.policies[policyType]; ok && o.key != owner {
		return o.display
	}
	r.policies[policyType] = claimant{key: owner, display: display}
	return ""
}
