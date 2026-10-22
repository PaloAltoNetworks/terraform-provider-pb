// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider_test

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

// HCL builders for option A, so each step reads as the tree it declares.

func ruleA(name, action string) string {
	return fmt.Sprintf("  item {\n    rule {\n      name   = %q\n      action = %q\n    }\n  }\n", name, action)
}

func sectionA(name string, rules ...[2]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  item {\n    section {\n      name = %q\n", name)
	for _, r := range rules {
		fmt.Fprintf(&b, "      rule {\n        name   = %q\n        action = %q\n      }\n", r[0], r[1])
	}
	b.WriteString("    }\n  }\n")
	return b.String()
}

func policyA(e env, ext []mockapi.Extension, items ...string) string {
	return e.provider(ext...) + "resource \"orderpoc_policy_a\" \"web\" {\n  name = \"web\"\n" + strings.Join(items, "") + "}\n"
}

var (
	adm    = ruleA("allow_admins", "allow")
	tor    = ruleA("block_tor", "block")
	paste  = ruleA("block_pastebin", "block")
	deny   = ruleA("default_deny", "block")
	cweb   = ruleA("contractor_web", "allow")
	github = [2]string{"github", "allow"}
	ssh    = [2]string{"ssh_bastion", "allow"}
	torIn  = [2]string{"block_tor", "block"}
	cwebIn = [2]string{"contractor_web", "allow"}
)

// truncate is a PreConfig: each step's writes are then exactly what that
// step's apply did.
func (e env) truncate() func() { return func() { _ = os.WriteFile(e.callLog, nil, 0o644) } }

func (e env) checkWrites(t *testing.T, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got := e.writes(t); !reflect.DeepEqual(got, want) {
			return fmt.Errorf("API writes:\n  got  %v\n  want %v", got, want)
		}
		return nil
	}
}

func TestPolicyA_Lifecycle(t *testing.T) {
	e := newEnv(t)
	ids := map[string]string{}
	keep := func(names ...string) resource.TestCheckFunc {
		var fs []resource.TestCheckFunc
		for _, n := range names {
			fs = append(fs, e.keepsID("web", n, ids))
		}
		return resource.ComposeTestCheckFunc(fs...)
	}
	update := plancheck.ExpectResourceAction("orderpoc_policy_a.web", plancheck.ResourceActionUpdate)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy: func(*terraform.State) error {
			if got, _ := e.order("web"); got != "" {
				return fmt.Errorf("destroy left %s", got)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: policyA(e, nil, adm, tor, sectionA("engineering", github, ssh), sectionA("contractors", cwebIn), deny),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion],[contractors:contractor_web],default_deny"),
					keep("allow_admins", "block_tor", "engineering", "github", "ssh_bastion", "contractors", "contractor_web", "default_deny"),
				),
			},
			{
				// Insert: one create, placed directly in its final spot.
				PreConfig:        e.truncate(),
				Config:           policyA(e, nil, adm, paste, tor, sectionA("engineering", github, ssh), sectionA("contractors", cwebIn), deny),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{update}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_pastebin,block_tor,[engineering:github,ssh_bastion],[contractors:contractor_web],default_deny"),
					keep("allow_admins", "block_tor", "engineering", "github", "default_deny"),
					e.checkWrites(t, "CreateRule/core"),
				),
			},
			{
				// Reorder: one atomic move batch.
				PreConfig: e.truncate(),
				Config:    policyA(e, nil, paste, adm, tor, sectionA("engineering", github, ssh), sectionA("contractors", cwebIn), deny),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,allow_admins,block_tor,[engineering:github,ssh_bastion],[contractors:contractor_web],default_deny"),
					keep("allow_admins", "block_pastebin"),
					e.checkWrites(t, "Move/core"),
				),
			},
			{
				// Move into a section: the rule keeps its id.
				PreConfig: e.truncate(),
				Config:    policyA(e, nil, paste, adm, sectionA("engineering", github, ssh, torIn), sectionA("contractors", cwebIn), deny),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,allow_admins,[engineering:github,ssh_bastion,block_tor],[contractors:contractor_web],default_deny"),
					keep("block_tor"),
					e.checkWrites(t, "Move/core"),
				),
			},
			{
				// Edit content in place.
				PreConfig: e.truncate(),
				Config:    policyA(e, nil, paste, adm, sectionA("engineering", github, [2]string{"ssh_bastion", "block"}, torIn), sectionA("contractors", cwebIn), deny),
				Check: resource.ComposeTestCheckFunc(
					keep("ssh_bastion"),
					e.checkWrites(t, "UpdateRule/core"),
				),
			},
			{
				// Delete a section but keep its rule: one apply, because this
				// resource moves the rule out before deleting the section.
				PreConfig: e.truncate(),
				Config:    policyA(e, nil, paste, adm, sectionA("engineering", github, [2]string{"ssh_bastion", "block"}, torIn), cweb, deny),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,allow_admins,[engineering:github,ssh_bastion,block_tor],contractor_web,default_deny"),
					keep("contractor_web"),
					e.checkWrites(t, "Move/core", "DeleteSection/core"),
				),
			},
			{
				// Rename: name is the identity, so this is a delete and a create.
				Config: policyA(e, nil, paste, adm, sectionA("engineering", [2]string{"github_cloud", "allow"}, [2]string{"ssh_bastion", "block"}, torIn), cweb, deny),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,allow_admins,[engineering:github_cloud,ssh_bastion,block_tor],contractor_web,default_deny"),
					func(*terraform.State) error {
						if e.idOf("web", "github_cloud") == ids["github"] {
							return fmt.Errorf("a renamed rule is expected to get a new id")
						}
						return nil
					},
				),
			},
		},
	})
}

// The API refuses to delete a section that still holds rules. Option A is one
// resource, so it orders its own calls and never hits that: these are the
// section-delete cases option B has to solve across separate resources.
func TestPolicyA_DeletingSections(t *testing.T) {
	e := newEnv(t)
	ext := []mockapi.Extension(nil)
	start := policyA(e, ext, adm, sectionA("engineering", github, ssh), sectionA("contractors", cwebIn), deny)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy: func(*terraform.State) error {
			if got, _ := e.order("web"); got != "" {
				return fmt.Errorf("destroy left %s", got)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: start,
				Check:  e.checkOrder("web", "allow_admins,[engineering:github,ssh_bastion],[contractors:contractor_web],default_deny"),
			},
			{
				// Delete a section together with its rules: one apply. Rules go
				// first, so the section is empty when its turn comes.
				PreConfig: e.truncate(),
				Config:    policyA(e, ext, adm, sectionA("contractors", cwebIn), deny),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,[contractors:contractor_web],default_deny"),
					e.checkWrites(t, "DeleteRule/core", "DeleteRule/core", "DeleteSection/core"),
				),
			},
			{
				// Both at once: of the section's rules one is deleted and one
				// is kept at the top level, and the section goes. Still one apply.
				PreConfig: func() {
					e.truncate()()
					if _, err := e.client.CreateRule("web", mockapi.RuleInput{Name: "contractor_ssh", Action: "allow", Enabled: true},
						&mockapi.Placement{Where: mockapi.Bottom, SectionID: e.idOf("web", "contractors")}); err != nil {
						t.Fatal(err)
					}
				},
				// The UI-made rule is declared here so it is adopted; deleting
				// it is part of the change under test.
				Config: policyA(e, ext, adm, sectionA("contractors", cwebIn, [2]string{"contractor_ssh", "allow"}), deny),
				Check:  e.checkOrder("web", "allow_admins,[contractors:contractor_web,contractor_ssh],default_deny"),
			},
			{
				PreConfig: e.truncate(),
				Config:    policyA(e, ext, adm, cweb, deny),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,contractor_web,default_deny"),
					e.checkWrites(t, "DeleteRule/core", "Move/core", "DeleteSection/core"),
				),
			},
			{
				// Leave a non-empty section in place for CheckDestroy: destroying
				// the resource must empty it before deleting it.
				Config: policyA(e, ext, adm, sectionA("engineering", github, ssh), deny),
				Check:  e.checkOrder("web", "allow_admins,[engineering:github,ssh_bastion],default_deny"),
			},
		},
	})
}

// The resource is authoritative: a rule made outside Terraform is in the
// refreshed state, so if the configuration does not declare it the plan
// removes it, visibly, like any other undeclared item.
func TestPolicyA_UndeclaredItemIsPlannedForDeletion(t *testing.T) {
	e := newEnv(t)
	cfg := policyA(e, nil, adm, deny)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				PreConfig: func() {
					e.truncate()()
					if _, err := e.client.CreateRule("web", mockapi.RuleInput{Name: "ui_rule", Action: "allow", Enabled: true}, &mockapi.Placement{Where: mockapi.Bottom}); err != nil {
						t.Fatal(err)
					}
				},
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_policy_a.web", plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,default_deny"),
					e.checkWrites(t, "DeleteRule/core"),
				),
			},
		},
	})
}

// Declaring a rule made outside Terraform adopts it by name, keeping the id
// the UI gave it, whether or not the declared spot is where it already sits.
func TestPolicyA_AdoptKeepsID(t *testing.T) {
	cases := map[string]struct {
		items []string
		order string
	}{
		// In place: nothing to apply. This once failed, when ownership was
		// tracked in private state and a no-op plan never recorded adoption.
		"in place": {[]string{adm, deny, ruleA("ui_rule", "allow")}, "allow_admins,default_deny,ui_rule"},
		"moved":    {[]string{adm, ruleA("ui_rule", "allow"), deny}, "allow_admins,ui_rule,default_deny"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			adopted := policyA(e, nil, tc.items...)
			var uiID string
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: factories,
				Steps: []resource.TestStep{
					{Config: policyA(e, nil, adm, deny)},
					{
						PreConfig: func() {
							r, err := e.client.CreateRule("web", mockapi.RuleInput{Name: "ui_rule", Action: "allow", Enabled: true}, &mockapi.Placement{Where: mockapi.Bottom})
							if err != nil {
								t.Fatal(err)
							}
							uiID = r.ID
						},
						Config: adopted,
						Check: resource.ComposeTestCheckFunc(
							e.checkOrder("web", tc.order),
							func(*terraform.State) error {
								if got := e.idOf("web", "ui_rule"); got != uiID {
									return fmt.Errorf("adopted rule changed id from %s to %s", uiID, got)
								}
								return nil
							},
						),
					},
					{
						// Adopted: removing it from the configuration deletes it.
						Config: policyA(e, nil, adm, deny),
						Check:  e.checkOrder("web", "allow_admins,default_deny"),
					},
				},
			})
		})
	}
}

func TestPolicyA_DriftIsShownAndReverted(t *testing.T) {
	e := newEnv(t)
	cfg := policyA(e, nil, adm, tor, deny)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				// Someone reorders in the UI; the next apply puts it back.
				PreConfig: func() {
					if err := e.client.Move("web", []mockapi.Move{{Subject: e.idOf("web", "default_deny"), Target: mockapi.Placement{Where: mockapi.Top}}}); err != nil {
						t.Fatal(err)
					}
				},
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_policy_a.web", plancheck.ResourceActionUpdate),
				}},
				Check: e.checkOrder("web", "allow_admins,block_tor,default_deny"),
			},
		},
	})
}

func TestPolicyA_Validation(t *testing.T) {
	e := newEnv(t)
	cases := map[string]struct {
		items []string
		want  string
	}{
		"duplicate rule name":    {[]string{adm, sectionA("s", [2]string{"allow_admins", "allow"})}, `Duplicate rule name`},
		"duplicate section name": {[]string{sectionA("s"), sectionA("s")}, `Duplicate section name`},
		"empty item":             {[]string{"  item {}\n"}, `exactly one rule block or one section block`},
		"rule and section":       {[]string{"  item {\n    rule {\n      name = \"a\"\n      action = \"allow\"\n    }\n    section {\n      name = \"s\"\n    }\n  }\n"}, `exactly one rule block`},
		"missing action":         {[]string{"  item {\n    rule {\n      name = \"a\"\n    }\n  }\n"}, `"action" is required`},
		"bad action":             {[]string{ruleA("a", "maybe")}, `must be "allow" or "block"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: factories,
				Steps: []resource.TestStep{{
					Config:      policyA(e, nil, tc.items...),
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(tc.want),
				}},
			})
		})
	}
}

func TestPolicyA_Import(t *testing.T) {
	e := newEnv(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyA(e, nil, adm, sectionA("engineering", github), deny)},
			{
				Config:            policyA(e, nil, adm, sectionA("engineering", github), deny),
				ResourceName:      "orderpoc_policy_a.web",
				ImportState:       true,
				ImportStateId:     "web",
				ImportStateVerify: true,
			},
		},
	})
}

// The real API pages its listing, so the provider must read a policy in
// several calls. A cap of two rows per page makes this small policy span four
// pages; every edit and an import must still come out right.
func TestPolicyA_ReadsAcrossPages(t *testing.T) {
	e := newEnv(t)
	e.extraProvider = "  page_size_cap = 2\n"
	full := policyA(e, nil, adm, tor, sectionA("engineering", github, ssh), deny)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{
				Config: full,
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion],default_deny"),
					func(*terraform.State) error {
						raw, _ := readFile(e.callLog)
						if strings.Count(raw, `"op":"ListPolicy"`) < 4 {
							return fmt.Errorf("expected paged reads, call log:\n%s", raw)
						}
						return nil
					},
				),
			},
			{
				Config:            full,
				ResourceName:      "orderpoc_policy_a.web",
				ImportState:       true,
				ImportStateId:     "web",
				ImportStateVerify: true,
			},
			{
				Config: policyA(e, nil, tor, adm, sectionA("engineering", ssh, github), paste, deny),
				Check:  e.checkOrder("web", "block_tor,allow_admins,[engineering:ssh_bastion,github],block_pastebin,default_deny"),
			},
		},
	})
}

// With the replace-policy extension the same edit is one atomic call.
func TestPolicyA_ReplacePolicyExtension(t *testing.T) {
	ext := []mockapi.Extension{mockapi.ExtReplacePolicy}
	e := newEnv(t, ext...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyA(e, ext, adm, tor, sectionA("engineering", github), deny)},
			{
				PreConfig: e.truncate(),
				Config:    policyA(e, ext, tor, paste, sectionA("engineering", github, [2]string{"allow_admins", "allow"}), deny),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_tor,block_pastebin,[engineering:github,allow_admins],default_deny"),
					e.checkWrites(t, "ReplacePolicy/extension"),
				),
			},
		},
	})
}
