// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// A container cannot delete a rule (its orderpoc_rule_b owns that), so a rule
// made outside Terraform in a container fails the plan, naming it. Adopting it
// is importing it into an orderpoc_rule_b and listing it, which is a config
// change, so the plan is never empty.
func TestPolicyB_UnlistedItemFailsPlan(t *testing.T) {
	cases := map[string]struct {
		place  func(e env) *mockapi.Placement
		where  string
		adopt  []any
		result string
	}{
		"top level": {
			place:  func(env) *mockapi.Placement { return &mockapi.Placement{Where: mockapi.Bottom} },
			where:  `the top level of policy "web"`,
			adopt:  []any{"allow_admins", sec("engineering", "github"), "default_deny", "ui_rule"},
			result: "allow_admins,[engineering:github],default_deny,ui_rule",
		},
		"in a section": {
			place: func(e env) *mockapi.Placement {
				return &mockapi.Placement{Where: mockapi.Bottom, SectionID: e.idOf("web", "engineering")}
			},
			where:  `section "engineering"`,
			adopt:  []any{"allow_admins", sec("engineering", "github", "ui_rule"), "default_deny"},
			result: "allow_admins,[engineering:github,ui_rule],default_deny",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			cfg := policyB(e, nil, "allow_admins", sec("engineering", "github"), "default_deny")
			var uiID string
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: factories,
				Steps: []resource.TestStep{
					{Config: cfg},
					{
						PreConfig: func() {
							r, err := e.client.CreateRule("web", mockapi.RuleInput{Name: "ui_rule", Action: "allow", Enabled: true}, tc.place(e))
							if err != nil {
								t.Fatal(err)
							}
							uiID = r.ID
						},
						Config:      cfg,
						ExpectError: regexp.MustCompile(`(?s)` + regexp.QuoteMeta(tc.where) + `.*does not list.*"ui_rule"`),
					},
					{
						// Adopt: import the rule, then list it.
						Config:       policyB(e, nil, tc.adopt...),
						ResourceName: "orderpoc_rule_b.ui_rule",
						ImportState:  true,
						ImportStateIdFunc: func(*terraform.State) (string, error) {
							return "web/" + uiID, nil
						},
						ImportStatePersist: true,
					},
					{
						Config: policyB(e, nil, tc.adopt...),
						Check: resource.ComposeTestCheckFunc(
							e.checkOrder("web", tc.result),
							func(*terraform.State) error {
								if got := e.idOf("web", "ui_rule"); got != uiID {
									return fmt.Errorf("adopted rule changed id from %s to %s", uiID, got)
								}
								return nil
							},
						),
					},
				},
			})
		})
	}
}

func TestPolicyB_DriftIsShownAndReverted(t *testing.T) {
	e := newEnv(t)
	cfg := policyB(e, nil, "allow_admins", "block_tor", sec("engineering", "github", "ssh_bastion"), "default_deny")
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				// Reorders in the UI, at the top level and inside a section.
				PreConfig: func() {
					err := e.client.Move("web", []mockapi.Move{
						{Subject: e.idOf("web", "default_deny"), Target: mockapi.Placement{Where: mockapi.Top}},
						{Subject: e.idOf("web", "ssh_bastion"), Target: mockapi.Placement{Where: mockapi.Top, SectionID: e.idOf("web", "engineering")}},
					})
					if err != nil {
						t.Fatal(err)
					}
				},
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_policy_order_b.web", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_section_b.engineering", plancheck.ResourceActionUpdate),
				}},
				Check: e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion],default_deny"),
			},
		},
	})
}

// A rule listed by two containers is caught at plan time by the claim
// registry when both ids are known.
func TestPolicyB_RuleInTwoContainersFailsPlan(t *testing.T) {
	e := newEnv(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyB(e, nil, "allow_admins", sec("engineering", "github"), "default_deny")},
			{
				// allow_admins is listed at the top level and in engineering.
				Config:      policyB(e, nil, "allow_admins", sec("engineering", "github", "allow_admins"), "default_deny"),
				ExpectError: regexp.MustCompile(`Rule listed by two containers`),
			},
		},
	})
}

func TestPolicyB_Validation(t *testing.T) {
	e := newEnv(t)
	rules := `resource "orderpoc_rule_b" "a" {
  policy = "web"
  name   = "a"
  action = "allow"
}
resource "orderpoc_rule_b" "b" {
  policy = "web"
  name   = "b"
  action = "allow"
}
`
	top := func(items string) string {
		return e.provider() + rules + fmt.Sprintf("resource \"orderpoc_policy_order_b\" \"web\" {\n  policy = \"web\"\n  items  = [%s]\n}\n", items)
	}
	cases := map[string]struct{ cfg, want string }{
		// The schema: elements must be {id, name} objects.
		"id instead of resource": {top(`orderpoc_rule_b.a.id`), `object required, but\s+have string`},
		"object without name":    {top(`{ id = "0RLX" }`), `attribute "name" is\s+required`},
		// The provider: the same new rule twice is caught by name.
		"same new rule twice": {top(`orderpoc_rule_b.a, orderpoc_rule_b.a`), `are both "a"`},
		"bad action": {e.provider() + strings.Replace(rules, `name   = "a"
  action = "allow"`, `name   = "a"
  action = "maybe"`, 1), `must be one of`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: factories,
				Steps:                    []resource.TestStep{{Config: tc.cfg, PlanOnly: true, ExpectError: regexp.MustCompile(tc.want)}},
			})
		})
	}

	// With the ids known, the same item twice is caught by id.
	t.Run("same existing rule twice", func(t *testing.T) {
		e := newEnv(t)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{
				{Config: e.provider() + rules},
				{
					Config:      e.provider() + rules + "resource \"orderpoc_policy_order_b\" \"web\" {\n  policy = \"web\"\n  items  = [orderpoc_rule_b.a, orderpoc_rule_b.b, orderpoc_rule_b.a]\n}\n",
					ExpectError: regexp.MustCompile(`are the same item`),
				},
			},
		})
	})
}

func TestPolicyB_Import(t *testing.T) {
	e := newEnv(t)
	cfg := policyB(e, nil, "allow_admins", sec("engineering", "github", "ssh_bastion"), "default_deny")
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				Config: cfg, ResourceName: "orderpoc_rule_b.github", ImportState: true, ImportStateVerify: true,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return "web/" + e.idOf("web", "github"), nil },
			},
			{
				// Import lists every live member, in live order, with its name.
				Config: cfg, ResourceName: "orderpoc_section_b.engineering", ImportState: true, ImportStateVerify: true,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return "web/" + e.idOf("web", "engineering"), nil },
			},
			{
				Config: cfg, ResourceName: "orderpoc_policy_order_b.web", ImportState: true, ImportStateVerify: true,
				ImportStateId: "web",
			},
		},
	})
}

// Every B resource writes to the same policy, Terraform applies them in
// parallel, and the API rejects concurrent writes to one policy. A simulated
// server delay makes that collide often; the retries must absorb it.
func TestPolicyB_ConcurrentWrites(t *testing.T) {
	e := newEnv(t)
	e.extraProvider = "  write_delay_ms = 30\n"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyB(e, nil, "allow_admins", "block_tor", sec("engineering", "github", "ssh_bastion"), sec("contractors", "contractor_web"), "default_deny"),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion],[contractors:contractor_web],default_deny"),
					func(*terraform.State) error {
						if n := e.rejectedWrites(); n == 0 {
							return fmt.Errorf("expected parallel writes to collide at least once")
						} else {
							t.Logf("concurrent-write rejections absorbed by retries: %d", n)
						}
						return nil
					},
				),
			},
		},
	})
}

func TestPolicyB_ReadsAcrossPages(t *testing.T) {
	e := newEnv(t)
	e.extraProvider = "  page_size_cap = 2\n"
	cfg := policyB(e, nil, "allow_admins", "block_tor", sec("engineering", "github", "ssh_bastion"), "default_deny")
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg, Check: e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion],default_deny")},
			{
				Config: policyB(e, nil, "block_tor", sec("engineering", "ssh_bastion", "github", "allow_admins"), "default_deny"),
				Check:  e.checkOrder("web", "block_tor,[engineering:ssh_bastion,github,allow_admins],default_deny"),
			},
		},
	})
}

// B2-specific: a container's elements carry the rule's name, so a rename
// shows on the container too, but must not move anything or keep a diff.
func TestPolicyB_Rename(t *testing.T) {
	e := newEnv(t)
	base := policyB(e, nil, "allow_admins", sec("engineering", "github"), "default_deny")
	renamed := strings.Replace(base, `name   = "github"`, `name   = "github_cloud"`, 1)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: base},
			{
				// Renamed in configuration: rule and section both show it.
				PreConfig: e.truncate(),
				Config:    renamed,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_rule_b.github", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_section_b.engineering", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_policy_order_b.web", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,[engineering:github_cloud],default_deny"),
					// The section's apply has nothing to move.
					e.checkWrites(t, "UpdateRule/core"),
				),
			},
			{
				// Renamed in the UI: the next apply puts the name back.
				PreConfig: func() {
					if _, err := e.client.UpdateRule("web", e.idOf("web", "github_cloud"), mockapi.RuleInput{Name: "gh", Action: "allow", Enabled: true}); err != nil {
						t.Fatal(err)
					}
				},
				Config: renamed,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_rule_b.github", plancheck.ResourceActionUpdate),
				}},
				Check: e.checkOrder("web", "allow_admins,[engineering:github_cloud],default_deny"),
			},
		},
	})
}

// B2-specific: the container identifies items it cannot see an id for by
// name. Two different new rules with one name are then indistinguishable from
// one rule written twice, so the first plan fails. Once their ids exist, the
// same list only warns that the plan cannot tell them apart.
func TestPolicyB_SharedName(t *testing.T) {
	e := newEnv(t)
	rules := e.provider() + `
resource "orderpoc_rule_b" "one" {
  policy = "web"
  name   = "same"
  action = "allow"
}
resource "orderpoc_rule_b" "two" {
  policy = "web"
  name   = "same"
  action = "block"
}
`
	order := `
resource "orderpoc_policy_order_b" "web" {
  policy = "web"
  items  = [orderpoc_rule_b.one, orderpoc_rule_b.two]
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: rules + order, ExpectError: regexp.MustCompile(`are both "same"`)},
			{Config: rules},
			{
				Config: rules + order,
				Check:  e.checkOrder("web", "same,same"),
			},
		},
	})
}
