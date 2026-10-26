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

// HCL builders for option C. A rule's section is the name of an
// orderpoc_section_c in the same configuration, or "" for the top level.

type itemC struct {
	kind, name, section, action string
	pos                         int64
}

func rc(name string, pos int64) itemC { return itemC{"rule", name, "", actionFor(name), pos} }
func rcIn(section, name string, pos int64) itemC {
	return itemC{"rule", name, section, actionFor(name), pos}
}
func sc(name string, pos int64) itemC { return itemC{"section", name, "", "", pos} }

func actionFor(name string) string {
	if strings.HasPrefix(name, "block_") || strings.HasSuffix(name, "_deny") {
		return "block"
	}
	return "allow"
}

func policyC(e env, ext []mockapi.Extension, items ...itemC) string {
	var b strings.Builder
	b.WriteString(e.provider(ext...))
	for _, it := range items {
		if it.kind == "section" {
			fmt.Fprintf(&b, "resource \"orderpoc_section_c\" %q {\n  policy   = \"web\"\n  name     = %q\n  position = %d\n}\n", it.name, it.name, it.pos)
			continue
		}
		fmt.Fprintf(&b, "resource \"orderpoc_rule_c\" %q {\n  policy   = \"web\"\n  name     = %q\n  action   = %q\n  position = %d\n", it.name, it.name, it.action, it.pos)
		if it.section != "" {
			fmt.Fprintf(&b, "  section_id = orderpoc_section_c.%s.id\n", it.section)
		}
		b.WriteString("}\n")
	}
	return b.String()
}

var positionsExt = []mockapi.Extension{mockapi.ExtPositions}

func targetC(over ...itemC) []itemC {
	base := []itemC{
		rc("allow_admins", 10), rc("block_tor", 20),
		sc("engineering", 30), rcIn("engineering", "github", 10), rcIn("engineering", "ssh_bastion", 20),
		rc("default_deny", 40),
	}
	for _, o := range over {
		replaced := false
		for i := range base {
			if base[i].kind == o.kind && base[i].name == o.name {
				base[i], replaced = o, true
			}
		}
		if !replaced {
			base = append(base, o)
		}
	}
	return base
}

func TestPolicyC_Lifecycle(t *testing.T) {
	e := newEnv(t)
	ids := map[string]string{}
	keep := func(names ...string) resource.TestCheckFunc {
		var fs []resource.TestCheckFunc
		for _, n := range names {
			fs = append(fs, e.keepsID("web", n, ids))
		}
		return resource.ComposeTestCheckFunc(fs...)
	}
	noop := func(addr string) plancheck.PlanCheck {
		return plancheck.ExpectResourceAction(addr, plancheck.ResourceActionNoop)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyC(e, positionsExt, targetC()...),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion],default_deny"),
					keep("allow_admins", "block_tor", "engineering", "github", "ssh_bastion", "default_deny"),
				),
			},
			{
				// Insert: one new resource, created directly at its position.
				PreConfig: e.truncate(),
				Config:    policyC(e, positionsExt, targetC(rc("block_pastebin", 15))...),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_rule_c.block_pastebin", plancheck.ResourceActionCreate),
					noop("orderpoc_rule_c.allow_admins"), noop("orderpoc_rule_c.block_tor"), noop("orderpoc_section_c.engineering"),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_pastebin,block_tor,[engineering:github,ssh_bastion],default_deny"),
					e.checkWrites(t, "CreateRuleAt/extension"),
				),
			},
			{
				// Reorder: one number on one resource.
				PreConfig: e.truncate(),
				Config:    policyC(e, positionsExt, targetC(rc("block_pastebin", 15), rc("allow_admins", 25))...),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_rule_c.allow_admins", plancheck.ResourceActionUpdate),
					noop("orderpoc_rule_c.block_tor"),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,block_tor,allow_admins,[engineering:github,ssh_bastion],default_deny"),
					keep("allow_admins"),
					e.checkWrites(t, "PlaceRule/extension"),
				),
			},
			{
				// Move into a section: section_id and position on one rule.
				PreConfig: e.truncate(),
				Config:    policyC(e, positionsExt, targetC(rc("block_pastebin", 15), rc("allow_admins", 25), rcIn("engineering", "block_tor", 30))...),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,allow_admins,[engineering:github,ssh_bastion,block_tor],default_deny"),
					keep("block_tor"),
					e.checkWrites(t, "PlaceRule/extension"),
				),
			},
			{
				// Edit content: no placement call.
				PreConfig: e.truncate(),
				Config: strings.Replace(policyC(e, positionsExt, targetC(rc("block_pastebin", 15), rc("allow_admins", 25), rcIn("engineering", "block_tor", 30))...),
					"name     = \"github\"\n  action   = \"allow\"", "name     = \"github\"\n  action   = \"block\"", 1),
				Check: resource.ComposeTestCheckFunc(
					keep("github"),
					e.checkWrites(t, "UpdateRule/core"),
				),
			},
			{
				// Swap two positions: each target is held by the other until
				// it moves; parking lets both through in one apply.
				Config: policyC(e, positionsExt, targetC(rc("block_pastebin", 25), rc("allow_admins", 15), rcIn("engineering", "block_tor", 30))...),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_pastebin,[engineering:github,ssh_bastion,block_tor],default_deny"),
					keep("allow_admins", "block_pastebin"),
				),
			},
			{
				// Rotate three inside a section.
				Config: policyC(e, positionsExt, targetC(rc("block_pastebin", 25), rc("allow_admins", 15),
					rcIn("engineering", "github", 20), rcIn("engineering", "ssh_bastion", 30), rcIn("engineering", "block_tor", 10))...),
				Check: e.checkOrder("web", "allow_admins,block_pastebin,[engineering:block_tor,github,ssh_bastion],default_deny"),
			},
		},
	})
}

func TestPolicyC_DeletingSections(t *testing.T) {
	t.Run("with its rules: one apply", func(t *testing.T) {
		e := newEnv(t)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{
				{Config: policyC(e, positionsExt, targetC()...)},
				{
					// The rules point at the section, so Terraform deletes them
					// first and the section is empty when its turn comes.
					PreConfig: e.truncate(),
					Config:    policyC(e, positionsExt, rc("allow_admins", 10), rc("block_tor", 20), rc("default_deny", 40)),
					Check: resource.ComposeTestCheckFunc(
						e.checkOrder("web", "allow_admins,block_tor,default_deny"),
						e.checkWrites(t, "DeleteRule/core", "DeleteRule/core", "DeleteSection/core"),
					),
				},
			},
		})
	})

	t.Run("keeping its rules: fails without the release extension", func(t *testing.T) {
		e := newEnv(t)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{
				{Config: policyC(e, positionsExt, targetC()...)},
				{
					// Terraform deletes the section before it updates the rules
					// that leave it, so the API refuses: they are still inside.
					Config:      policyC(e, positionsExt, rc("allow_admins", 10), rc("block_tor", 20), rc("github", 30), rc("ssh_bastion", 35), rc("default_deny", 40)),
					ExpectError: regexp.MustCompile(`Section still holds rules`),
				},
			},
		})
	})

	t.Run("keeping its rules: two applies", func(t *testing.T) {
		e := newEnv(t)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{
				{Config: policyC(e, positionsExt, targetC()...)},
				{
					// First move the rules out, keeping the section.
					Config: policyC(e, positionsExt, rc("allow_admins", 10), rc("block_tor", 20), sc("engineering", 30), rc("github", 31), rc("ssh_bastion", 32), rc("default_deny", 40)),
					Check:  e.checkOrder("web", "allow_admins,block_tor,[engineering:],github,ssh_bastion,default_deny"),
				},
				{
					// Then remove the now-empty section.
					Config: policyC(e, positionsExt, rc("allow_admins", 10), rc("block_tor", 20), rc("github", 31), rc("ssh_bastion", 32), rc("default_deny", 40)),
					Check:  e.checkOrder("web", "allow_admins,block_tor,github,ssh_bastion,default_deny"),
				},
			},
		})
	})

	t.Run("keeping its rules: one apply with the release extension", func(t *testing.T) {
		ext := []mockapi.Extension{mockapi.ExtPositions, mockapi.ExtReleaseSectionRules}
		e := newEnv(t)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{
				{Config: policyC(e, ext, targetC()...)},
				{
					Config: policyC(e, ext, rc("allow_admins", 10), rc("block_tor", 20), rc("github", 30), rc("ssh_bastion", 35), rc("default_deny", 40)),
					Check:  e.checkOrder("web", "allow_admins,block_tor,github,ssh_bastion,default_deny"),
				},
			},
		})
	})
}

// Ties between items of the configuration fail at plan time; a swap is not
// a tie, because planned positions are compared, not live ones.
func TestPolicyC_ConfiguredTieFailsPlan(t *testing.T) {
	e := newEnv(t)
	cases := map[string][]itemC{
		"two rules":              {rc("a", 10), rc("b", 10)},
		"a rule and a section":   {rc("a", 10), sc("s", 10)},
		"two rules in a section": {sc("s", 10), rcIn("s", "a", 5), rcIn("s", "b", 5)},
	}
	for name, items := range cases {
		t.Run(name, func(t *testing.T) {
			steps := []resource.TestStep{{Config: policyC(e, positionsExt, items...), ExpectError: regexp.MustCompile(`also plans`)}}
			if name == "two rules in a section" {
				// The section's id is unknown until it is created, so the
				// first plan cannot place its rules: the server catches the
				// tie. Once it exists, the plan does.
				steps = []resource.TestStep{
					{Config: policyC(e, positionsExt, sc("s", 10), rcIn("s", "a", 5), rcIn("s", "b", 6))},
					{Config: policyC(e, positionsExt, sc("s", 10), rcIn("s", "a", 5), rcIn("s", "b", 5)), ExpectError: regexp.MustCompile(`also plans`)},
				}
			}
			resource.UnitTest(t, resource.TestCase{ProtoV6ProviderFactories: factories, Steps: steps})
		})
	}
}

// A tie with an item made outside Terraform cannot be seen at plan time; the
// server rejects it at apply, after the item has waited for the spot.
func TestPolicyC_TieWithUIItemFailsApply(t *testing.T) {
	e := newEnv(t, positionsExt...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyC(e, positionsExt, rc("allow_admins", 10), rc("default_deny", 40))},
			{
				PreConfig: func() {
					p := int64(25)
					if _, err := e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_rule", Action: "allow", Enabled: true}, "", &p); err != nil {
						t.Fatal(err)
					}
				},
				Config:      policyC(e, positionsExt, rc("allow_admins", 25), rc("default_deny", 40)),
				ExpectError: regexp.MustCompile(`(?s)still held by "ui_rule"`),
			},
		},
	})
}

func TestPolicyC_NeedsPositionsExtension(t *testing.T) {
	e := newEnv(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{{
			Config:      policyC(e, nil, rc("a", 10)),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(`needs the positions extension`),
		}},
	})
}

// Option C manages only what it declares: an item made outside Terraform is
// left alone and shows no drift.
func TestPolicyC_UIItemIsIgnored(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := policyC(e, positionsExt, rc("allow_admins", 10), rc("default_deny", 40))
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				PreConfig: func() {
					p := int64(25)
					if _, err := e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_rule", Action: "allow", Enabled: true}, "", &p); err != nil {
						t.Fatal(err)
					}
				},
				Config:   cfg,
				PlanOnly: true,
			},
		},
	})
}

func TestPolicyC_DriftIsShownAndReverted(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := policyC(e, positionsExt, targetC()...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				// Moved in the UI: to another position, and out of its section.
				PreConfig: func() {
					if _, err := e.client.PlaceRule("web", e.idOf("web", "default_deny"), "", 5); err != nil {
						t.Fatal(err)
					}
					if _, err := e.client.PlaceRule("web", e.idOf("web", "github"), "", 35); err != nil {
						t.Fatal(err)
					}
				},
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_rule_c.default_deny", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_rule_c.github", plancheck.ResourceActionUpdate),
				}},
				Check: e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion],default_deny"),
			},
		},
	})
}

func TestPolicyC_Import(t *testing.T) {
	e := newEnv(t)
	cfg := policyC(e, positionsExt, targetC()...)
	id := func(name string) resource.ImportStateIdFunc {
		return func(*terraform.State) (string, error) { return "web/" + e.idOf("web", name), nil }
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{Config: cfg, ResourceName: "orderpoc_rule_c.github", ImportState: true, ImportStateVerify: true, ImportStateIdFunc: id("github")},
			{Config: cfg, ResourceName: "orderpoc_section_c.engineering", ImportState: true, ImportStateVerify: true, ImportStateIdFunc: id("engineering")},
		},
	})
}

func TestPolicyC_ConcurrentWrites(t *testing.T) {
	e := newEnv(t)
	e.extraProvider = "  write_delay_ms = 30\n"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyC(e, positionsExt, targetC()...),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion],default_deny"),
					func(*terraform.State) error {
						t.Logf("concurrent-write rejections absorbed by retries: %d", e.rejectedWrites())
						return nil
					},
				),
			},
		},
	})
}

func TestPolicyC_ReadsAcrossPages(t *testing.T) {
	e := newEnv(t)
	e.extraProvider = "  page_size_cap = 2\n"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyC(e, positionsExt, targetC()...)},
			{
				Config: policyC(e, positionsExt, targetC(sc("engineering", 5))...),
				Check:  e.checkOrder("web", "[engineering:github,ssh_bastion],allow_admins,block_tor,default_deny"),
			},
		},
	})
}
