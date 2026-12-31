// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests for prismabrowser_policy_positions.
//
// Destructive by design: the resource deletes every standalone rule and section
// of the sign-in policy that a test does not list, so run these only against a
// tenant nobody else uses, and never alongside another package's sign-in tests.
//
// resource.Test rather than resource.ParallelTest, and every rule chained with
// depends_on: the API fails some concurrent policy writes.
package policypositions_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
	pp "github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/policypositions"
)

const (
	address    = "prismabrowser_policy_positions.test"
	policyType = "sign-in"
)

// Reorder declares the top level in one order, then another, and confirms the live policy followed.
func TestAccPolicyPositions_Reorder(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configRulesAndSection(name, `
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = prismabrowser_sign_in_section.s.name },
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
`),
				Check: checkLiveTopLevel(t, "prismabrowser_sign_in_rule.a", "prismabrowser_sign_in_section.s", "prismabrowser_sign_in_rule.b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRulesAndSection(name, `
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = prismabrowser_sign_in_section.s.name },
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
`),
				Check: checkLiveTopLevel(t, "prismabrowser_sign_in_rule.b", "prismabrowser_sign_in_section.s", "prismabrowser_sign_in_rule.a"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A rule renamed in the same apply that moves it. name is a label, so the plan
// carries the rule's planned name and the apply must not report it inconsistent.
func TestAccPolicyPositions_RenameAndMove(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configRulesAndSection(name, `
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = prismabrowser_sign_in_section.s.name },
`),
			},
			{
				Config: configRenamedB(name, `
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = prismabrowser_sign_in_section.s.name },
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkLiveTopLevel(t, "prismabrowser_sign_in_rule.b", "prismabrowser_sign_in_rule.a", "prismabrowser_sign_in_section.s"),
					resource.TestCheckResourceAttr(address, "items.0.name", name+"-b-renamed"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A literal name that is not the rule's name is a label, not drift.
func TestAccPolicyPositions_LiteralName(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configRulesAndSection(name, `
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = "deny contractors" },
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = "allow corp" },
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = "contractors" },
`),
				Check: resource.TestCheckResourceAttr(address, "items.0.name", "deny contractors"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A rule and a section created outside Terraform show as a planned update, and apply deletes both.
func TestAccPolicyPositions_OutOfBand(t *testing.T) {
	name := acctest.RandName()
	var oobRule, oobSection string
	config := configRulesAndSection(name, `
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = prismabrowser_sign_in_section.s.name },
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
`)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() {
					c := acctest.APIClient(t)
					var err error
					oobRule, err = createRule(context.Background(), c, name+"-oob")
					if err != nil {
						t.Fatalf("creating out-of-band rule: %v", err)
					}
					oobSection, err = createSection(context.Background(), c, name+"-oob-section")
					if err != nil {
						t.Fatalf("creating out-of-band section: %v", err)
					}
				},
				Config: config,
				Check: func(*terraform.State) error {
					c := acctest.APIClient(t)
					if err := exists(context.Background(), c, "/rules/"+oobRule); !errors.Is(err, client.ErrNotFound) {
						return fmt.Errorf("out-of-band rule %s survived the apply (err=%v)", oobRule, err)
					}
					if err := exists(context.Background(), c, "/sections/"+oobSection); !errors.Is(err, client.ErrNotFound) {
						return fmt.Errorf("out-of-band section %s survived the apply (err=%v)", oobSection, err)
					}
					return nil
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Import adopts the top level in its live order. name references each rule's
// name here, which is what an import reads, so nothing has to be ignored.
func TestAccPolicyPositions_Import(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configRulesAndSection(name, `
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = prismabrowser_sign_in_section.s.name },
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
`),
			},
			{
				ResourceName:      address,
				ImportState:       true,
				ImportStateId:     policyType,
				ImportStateVerify: true,
			},
		},
	})
}

// Without an import block the resource would be created, which the plan rejects before anything runs.
func TestAccPolicyPositions_CreateRejected(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "prismabrowser_policy_positions" "test" {
  policy_type = %q
  items       = []
}
`, policyType),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`prismabrowser_policy_positions cannot be created`),
			},
		},
	})
}

// A rule moves out of a section to the top level. The section resource keeps
// it in the section for this resource to take, and nothing is deleted.
func TestAccPolicyPositions_MoveOutOfSection(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configSectionWithRule(name, `
    { id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
`, `
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = prismabrowser_sign_in_section.s.name },
`),
				Check: checkInSection(t, "prismabrowser_sign_in_rule.b", "prismabrowser_sign_in_section.s"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configSectionWithRule(name, ``, `
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = prismabrowser_sign_in_section.s.name },
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
`),
				Check: checkLiveTopLevel(t, "prismabrowser_sign_in_rule.a", "prismabrowser_sign_in_section.s", "prismabrowser_sign_in_rule.b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A section is removed from the configuration while one of its rules moves to the top level and
// the other is removed too. The promoted rule must survive with its id, whichever of this resource
// and the section's own destroy runs first.
func TestAccPolicyPositions_RemoveSectionPromoteRule(t *testing.T) {
	name := acctest.RandName()
	var ruleB, ruleC, sectionS string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: ruleConfig("a", name+"-a", "") + ruleConfig("b", name+"-b", "prismabrowser_sign_in_rule.a") + ruleConfig("c", name+"-c", "prismabrowser_sign_in_rule.b") + fmt.Sprintf(`
resource "prismabrowser_sign_in_section" "s" {
  name  = "%[1]s-s"
  items = [
    { id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
    { id = prismabrowser_sign_in_rule.c.id, name = prismabrowser_sign_in_rule.c.name },
  ]
}

import {
  to = prismabrowser_policy_positions.test
  id = "sign-in"
}

resource "prismabrowser_policy_positions" "test" {
  policy_type = %[2]q
  items = [
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { type = "section", id = prismabrowser_sign_in_section.s.id, name = prismabrowser_sign_in_section.s.name },
  ]
}
`, name, policyType),
				Check: resource.ComposeTestCheckFunc(
					checkLiveTopLevel(t, "prismabrowser_sign_in_rule.a", "prismabrowser_sign_in_section.s"),
					checkInSection(t, "prismabrowser_sign_in_rule.b", "prismabrowser_sign_in_section.s"),
					checkInSection(t, "prismabrowser_sign_in_rule.c", "prismabrowser_sign_in_section.s"),
					func(s *terraform.State) error {
						ruleB = s.RootModule().Resources["prismabrowser_sign_in_rule.b"].Primary.ID
						ruleC = s.RootModule().Resources["prismabrowser_sign_in_rule.c"].Primary.ID
						sectionS = s.RootModule().Resources["prismabrowser_sign_in_section.s"].Primary.ID
						return nil
					},
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: ruleConfig("a", name+"-a", "") + ruleConfig("b", name+"-b", "prismabrowser_sign_in_rule.a") + fmt.Sprintf(`
import {
  to = prismabrowser_policy_positions.test
  id = "sign-in"
}

resource "prismabrowser_policy_positions" "test" {
  policy_type = %[1]q
  items = [
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
  ]
}
`, policyType),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("prismabrowser_sign_in_section.s", plancheck.ResourceActionDestroy),
						plancheck.ExpectResourceAction("prismabrowser_sign_in_rule.c", plancheck.ResourceActionDestroy),
						plancheck.ExpectResourceAction("prismabrowser_sign_in_rule.b", plancheck.ResourceActionNoop),
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeTestCheckFunc(
					checkLiveTopLevel(t, "prismabrowser_sign_in_rule.a", "prismabrowser_sign_in_rule.b"),
					resource.TestCheckResourceAttrWith("prismabrowser_sign_in_rule.b", "id", func(id string) error {
						if id != ruleB {
							return fmt.Errorf("prismabrowser_sign_in_rule.b was recreated: id %s, was %s", id, ruleB)
						}
						return nil
					}),
					func(*terraform.State) error {
						c := acctest.APIClient(t)
						if err := exists(context.Background(), c, "/sections/"+sectionS); !errors.Is(err, client.ErrNotFound) {
							return fmt.Errorf("section %s survived the apply (err=%v)", sectionS, err)
						}
						if err := exists(context.Background(), c, "/rules/"+ruleC); !errors.Is(err, client.ErrNotFound) {
							return fmt.Errorf("rule %s survived the apply (err=%v)", ruleC, err)
						}
						return nil
					},
				),
			},
		},
	})
}

// A section created outside Terraform holds a rule the configuration lists at the top level. This
// resource deletes the section, and the rule must survive with its id, not go down with it.
func TestAccPolicyPositions_PromoteOutOfUnmanagedSection(t *testing.T) {
	name := acctest.RandName()
	var ruleB, corp string
	config := ruleConfig("a", name+"-a", "") + ruleConfig("b", name+"-b", "prismabrowser_sign_in_rule.a") + fmt.Sprintf(`
import {
  to = prismabrowser_policy_positions.test
  id = "sign-in"
}

resource "prismabrowser_policy_positions" "test" {
  policy_type = %q
  items = [
    { type = "rule", id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { type = "rule", id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
  ]
}
`, policyType)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					checkLiveTopLevel(t, "prismabrowser_sign_in_rule.a", "prismabrowser_sign_in_rule.b"),
					func(s *terraform.State) error {
						ruleB = s.RootModule().Resources["prismabrowser_sign_in_rule.b"].Primary.ID
						return nil
					},
				),
			},
			{
				PreConfig: func() {
					c := acctest.APIClient(t)
					var err error
					corp, err = createSection(context.Background(), c, name+"-corp")
					if err != nil {
						t.Fatalf("creating out-of-band section: %v", err)
					}
					if err := moveIntoSection(context.Background(), c, corp, ruleB); err != nil {
						t.Fatalf("moving %s into out-of-band section %s: %v", ruleB, corp, err)
					}
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("prismabrowser_sign_in_rule.b", plancheck.ResourceActionNoop),
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: resource.ComposeTestCheckFunc(
					checkLiveTopLevel(t, "prismabrowser_sign_in_rule.a", "prismabrowser_sign_in_rule.b"),
					resource.TestCheckResourceAttrWith("prismabrowser_sign_in_rule.b", "id", func(id string) error {
						if id != ruleB {
							return fmt.Errorf("prismabrowser_sign_in_rule.b was recreated: id %s, was %s", id, ruleB)
						}
						return nil
					}),
					func(*terraform.State) error {
						err := exists(context.Background(), acctest.APIClient(t), "/sections/"+corp)
						if !errors.Is(err, client.ErrNotFound) {
							return fmt.Errorf("out-of-band section %s survived the apply (err=%v)", corp, err)
						}
						return nil
					},
				),
			},
		},
	})
}

func ruleConfig(key, name, dependsOn string) string {
	deps := ""
	if dependsOn != "" {
		deps = fmt.Sprintf("\n  depends_on = [%s]", dependsOn)
	}
	return fmt.Sprintf(`
resource "prismabrowser_sign_in_rule" %[1]q {
  name   = %[2]q
  mode   = "active"
  action = "allow"
  scope  = { users = { is_any = true } }%[3]s
}
`, key, name, deps)
}

func configRulesAndSection(name, items string) string {
	return ruleConfig("a", name+"-a", "") + ruleConfig("b", name+"-b", "prismabrowser_sign_in_rule.a") + fmt.Sprintf(`
resource "prismabrowser_sign_in_section" "s" {
  name       = "%[1]s-s"
  items      = []
  depends_on = [prismabrowser_sign_in_rule.b]
}

import {
  to = prismabrowser_policy_positions.test
  id = "sign-in"
}

resource "prismabrowser_policy_positions" "test" {
  policy_type = %[2]q
  items = [%[3]s  ]
}
`, name, policyType, items)
}

func configRenamedB(name, items string) string {
	return ruleConfig("a", name+"-a", "") + ruleConfig("b", name+"-b-renamed", "prismabrowser_sign_in_rule.a") + fmt.Sprintf(`
resource "prismabrowser_sign_in_section" "s" {
  name       = "%[1]s-s"
  items      = []
  depends_on = [prismabrowser_sign_in_rule.b]
}

import {
  to = prismabrowser_policy_positions.test
  id = "sign-in"
}

resource "prismabrowser_policy_positions" "test" {
  policy_type = %[2]q
  items = [%[3]s  ]
}
`, name, policyType, items)
}

func configSectionWithRule(name, sectionItems, items string) string {
	return ruleConfig("a", name+"-a", "") + ruleConfig("b", name+"-b", "prismabrowser_sign_in_rule.a") + fmt.Sprintf(`
resource "prismabrowser_sign_in_section" "s" {
  name       = "%[1]s-s"
  items      = [%[2]s  ]
  depends_on = [prismabrowser_sign_in_rule.b]
}

import {
  to = prismabrowser_policy_positions.test
  id = "sign-in"
}

resource "prismabrowser_policy_positions" "test" {
  policy_type = %[3]q
  items = [%[4]s  ]
}
`, name, sectionItems, policyType, items)
}

// checkLiveTopLevel asserts the live top level is exactly these resources, in this order.
func checkLiveTopLevel(t *testing.T, resources ...string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		live, err := pp.NewAPI(acctest.APIClient(t)).ListOrder(context.Background(), policyType)
		if err != nil {
			return err
		}
		var got []string
		for _, l := range live {
			if l.Section == nil && !l.IsBaseline {
				got = append(got, l.Id)
			}
		}
		var want []string
		for _, r := range resources {
			rs, ok := s.RootModule().Resources[r]
			if !ok {
				return fmt.Errorf("%s not in state", r)
			}
			want = append(want, rs.Primary.ID)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			return fmt.Errorf("live top level is %v, want %v (%v)", got, want, resources)
		}
		return nil
	}
}

func checkInSection(t *testing.T, rule, section string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		live, err := pp.NewAPI(acctest.APIClient(t)).ListOrder(context.Background(), policyType)
		if err != nil {
			return err
		}
		ruleId := s.RootModule().Resources[rule].Primary.ID
		sectionId := s.RootModule().Resources[section].Primary.ID
		for _, l := range live {
			if l.Id != ruleId {
				continue
			}
			if l.Section == nil || l.Section.Id != sectionId {
				return fmt.Errorf("%s is not in %s: %+v", rule, section, l.Section)
			}
			return nil
		}
		return fmt.Errorf("%s (%s) is not in the live policy", rule, ruleId)
	}
}

func checkRulesDestroyed(t *testing.T) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		var c *client.Client
		for _, rs := range s.RootModule().Resources {
			path := ""
			if rs.Type == "prismabrowser_sign_in_rule" {
				path = "/rules/" + rs.Primary.ID
			}
			if rs.Type == "prismabrowser_sign_in_section" {
				path = "/sections/" + rs.Primary.ID
			}
			if path == "" {
				continue
			}
			if c == nil {
				c = acctest.APIClient(t)
			}
			err := exists(context.Background(), c, path)
			if errors.Is(err, client.ErrNotFound) {
				continue
			}
			if err != nil {
				return fmt.Errorf("checking %s was destroyed: %w", path, err)
			}
			return fmt.Errorf("%s still exists", path)
		}
		return nil
	}
}

func exists(ctx context.Context, c *client.Client, path string) error {
	_, err := c.Do(ctx, "GET", "/v1/policy/"+policyType+path, nil)
	return err
}

func createRule(ctx context.Context, c *client.Client, name string) (string, error) {
	raw, err := c.Do(ctx, "POST", "/v1/policy/"+policyType+"/rules", map[string]any{
		"name":   name,
		"mode":   "active",
		"action": "allow",
		"scope":  map[string]any{"users": map[string]any{"isAny": true}},
	})
	if err != nil {
		return "", err
	}
	var out client.IDResponse
	if err := client.Decode(raw, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}

// moveIntoSection sets the section's rules, moving them in from wherever they sit in the policy.
func moveIntoSection(ctx context.Context, c *client.Client, sectionId string, ruleIds ...string) error {
	_, err := c.Do(ctx, "PUT", "/v1/policy/"+policyType+"/sections/"+sectionId+"/positions", map[string]any{
		"positions": ruleIds,
	})
	return err
}

func createSection(ctx context.Context, c *client.Client, name string) (string, error) {
	raw, err := c.Do(ctx, "POST", "/v1/policy/"+policyType+"/sections", map[string]any{"name": name})
	if err != nil {
		return "", err
	}
	var out client.IDResponse
	if err := client.Decode(raw, &out); err != nil {
		return "", err
	}
	return out.Id, nil
}
