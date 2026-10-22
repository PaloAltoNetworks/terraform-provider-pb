// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider_test

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func destroyLeavesEmpty(e env) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got, _ := e.order("web"); got != "" {
			return fmt.Errorf("destroy left %s", got)
		}
		return nil
	}
}

func TestPolicyB_Lifecycle(t *testing.T) {
	e := newEnv(t)
	ids := map[string]string{}
	keep := func(names ...string) resource.TestCheckFunc {
		var fs []resource.TestCheckFunc
		for _, n := range names {
			fs = append(fs, e.keepsID("web", n, ids))
		}
		return resource.ComposeTestCheckFunc(fs...)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyB(e, nil, "allow_admins", "block_tor", sec("engineering", "github", "ssh_bastion"), sec("contractors", "contractor_web"), "default_deny"),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion],[contractors:contractor_web],default_deny"),
					keep("allow_admins", "block_tor", "engineering", "github", "ssh_bastion", "contractors", "contractor_web", "default_deny"),
				),
			},
			{
				// Insert: the rule is created at the top, then placed by the
				// top-level order. Only the two touched resources change.
				PreConfig: e.truncate(),
				Config:    policyB(e, nil, "allow_admins", "block_pastebin", "block_tor", sec("engineering", "github", "ssh_bastion"), sec("contractors", "contractor_web"), "default_deny"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_rule_b.block_pastebin", plancheck.ResourceActionCreate),
					plancheck.ExpectResourceAction("orderpoc_policy_order_b.web", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_section_b.engineering", plancheck.ResourceActionNoop),
					plancheck.ExpectResourceAction("orderpoc_rule_b.block_tor", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_pastebin,block_tor,[engineering:github,ssh_bastion],[contractors:contractor_web],default_deny"),
					keep("allow_admins", "block_tor", "default_deny"),
					e.checkWrites(t, "CreateRule/core", "Move/core"),
				),
			},
			{
				// Reorder at the top level: one move batch.
				PreConfig: e.truncate(),
				Config:    policyB(e, nil, "block_pastebin", "allow_admins", "block_tor", sec("engineering", "github", "ssh_bastion"), sec("contractors", "contractor_web"), "default_deny"),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,allow_admins,block_tor,[engineering:github,ssh_bastion],[contractors:contractor_web],default_deny"),
					e.checkWrites(t, "Move/core"),
				),
			},
			{
				// Reorder inside a section: only that section changes.
				PreConfig: e.truncate(),
				Config:    policyB(e, nil, "block_pastebin", "allow_admins", "block_tor", sec("engineering", "ssh_bastion", "github"), sec("contractors", "contractor_web"), "default_deny"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_section_b.engineering", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_policy_order_b.web", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,allow_admins,block_tor,[engineering:ssh_bastion,github],[contractors:contractor_web],default_deny"),
					e.checkWrites(t, "Move/core"),
				),
			},
			{
				// Move into a section: two containers change in one apply.
				PreConfig: e.truncate(),
				Config:    policyB(e, nil, "block_pastebin", "allow_admins", sec("engineering", "ssh_bastion", "github", "block_tor"), sec("contractors", "contractor_web"), "default_deny"),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,allow_admins,[engineering:ssh_bastion,github,block_tor],[contractors:contractor_web],default_deny"),
					keep("block_tor"),
				),
			},
			{
				// Move between two sections.
				Config: policyB(e, nil, "block_pastebin", "allow_admins", sec("engineering", "ssh_bastion", "github"), sec("contractors", "contractor_web", "block_tor"), "default_deny"),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,allow_admins,[engineering:ssh_bastion,github],[contractors:contractor_web,block_tor],default_deny"),
					keep("block_tor"),
				),
			},
			{
				// Move out of a section, back to the top level.
				Config: policyB(e, nil, "block_pastebin", "block_tor", "allow_admins", sec("engineering", "ssh_bastion", "github"), sec("contractors", "contractor_web"), "default_deny"),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,block_tor,allow_admins,[engineering:ssh_bastion,github],[contractors:contractor_web],default_deny"),
					keep("block_tor"),
				),
			},
			{
				// Edit content: only that rule changes.
				PreConfig: e.truncate(),
				Config: policyB(e, &bOpts{actions: map[string]string{"github": "block"}},
					"block_pastebin", "block_tor", "allow_admins", sec("engineering", "ssh_bastion", "github"), sec("contractors", "contractor_web"), "default_deny"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_rule_b.github", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_section_b.engineering", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeTestCheckFunc(
					keep("github"),
					e.checkWrites(t, "UpdateRule/core"),
				),
			},
		},
	})
}

// The API refuses to delete a section that still holds rules. A section
// depends on its rules, so Terraform destroys it before them; its Delete
// therefore empties it first, with today's API only.
func TestPolicyB_DeletingSections(t *testing.T) {
	e := newEnv(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyB(e, nil, "allow_admins", sec("engineering", "github", "ssh_bastion"), sec("contractors", "contractor_web"), "default_deny"),
			},
			{
				// Delete a section together with its rules: one apply.
				PreConfig: e.truncate(),
				Config:    policyB(e, nil, "allow_admins", sec("contractors", "contractor_web"), "default_deny"),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,[contractors:contractor_web],default_deny"),
					e.checkWrites(t, "Move/core", "DeleteSection/core", "DeleteRule/core", "DeleteRule/core"),
				),
			},
			{
				// Delete a section and keep its rule at the top level: one apply.
				PreConfig: e.truncate(),
				Config:    policyB(e, nil, "allow_admins", "contractor_web", "default_deny"),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,contractor_web,default_deny"),
					e.checkWrites(t, "Move/core", "DeleteSection/core", "Move/core"),
				),
			},
			{
				// Leave a non-empty section for CheckDestroy: destroying the
				// whole configuration must work too.
				Config: policyB(e, nil, "allow_admins", sec("engineering", "github", "ssh_bastion"), "default_deny"),
				Check:  e.checkOrder("web", "allow_admins,[engineering:github,ssh_bastion],default_deny"),
			},
		},
	})
}
