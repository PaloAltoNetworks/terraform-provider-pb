// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider_test

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// changesOnly is a plan check: of a container's `placements`, exactly the
// given keys differ between state and plan. It is how a test says "one line
// in the plan", whatever the plan's text looks like.
type changesOnly struct {
	addr string
	keys []string
}

func (c changesOnly) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	for _, rc := range req.Plan.ResourceChanges {
		if rc.Address != c.addr {
			continue
		}
		before, _ := rc.Change.Before.(map[string]any)
		after, _ := rc.Change.After.(map[string]any)
		bp, _ := before["placements"].(map[string]any)
		ap, _ := after["placements"].(map[string]any)
		var changed []string
		for k, v := range ap {
			if !reflect.DeepEqual(v, bp[k]) {
				changed = append(changed, k)
			}
		}
		for k := range bp {
			if _, ok := ap[k]; !ok {
				changed = append(changed, k)
			}
		}
		sort.Strings(changed)
		want := append([]string(nil), c.keys...)
		sort.Strings(want)
		if !reflect.DeepEqual(changed, want) {
			resp.Error = fmt.Errorf("%s: placements changed for %v, want %v", c.addr, changed, want)
		}
		return
	}
	resp.Error = fmt.Errorf("no planned change for %s", c.addr)
}

// itemD is one item of an option D configuration. kind "loose" is a rule
// resource that no list mentions.
type itemD struct {
	kind, name, section, action string
	pos                         int64
}

func rd(name string, pos int64) itemD { return itemD{"rule", name, "", actionFor(name), pos} }
func rdIn(section, name string, pos int64) itemD {
	return itemD{"rule", name, section, actionFor(name), pos}
}
func sd(name string, pos int64) itemD { return itemD{kind: "section", name: name, pos: pos} }
func rdLoose(name string) itemD       { return itemD{kind: "loose", name: name, action: actionFor(name)} }

// policyD renders a configuration: an orderpoc_rule_d per rule, an
// orderpoc_section_d per section listing its rules in the order given, and,
// withPolicy, the orderpoc_policy_d listing the top-level items in the order
// given.
func policyD(e env, withPolicy bool, items ...itemD) string {
	var b strings.Builder
	b.WriteString(e.provider(positionsExt...))
	for _, it := range items {
		if it.kind != "section" {
			fmt.Fprintf(&b, "resource \"orderpoc_rule_d\" %q {\n  policy = \"web\"\n  name   = %q\n  action = %q\n}\n", it.name, it.name, it.action)
		}
	}
	for _, s := range items {
		if s.kind != "section" {
			continue
		}
		fmt.Fprintf(&b, "resource \"orderpoc_section_d\" %q {\n  policy = \"web\"\n  name   = %q\n  items = [\n", s.name, s.name)
		for _, it := range items {
			if it.kind == "rule" && it.section == s.name {
				fmt.Fprintf(&b, "    { id = orderpoc_rule_d.%s, position = %d },\n", it.name, it.pos)
			}
		}
		b.WriteString("  ]\n}\n")
	}
	if withPolicy {
		b.WriteString("resource \"orderpoc_policy_d\" \"web\" {\n  policy = \"web\"\n  items = [\n")
		for _, it := range items {
			switch {
			case it.kind == "section":
				fmt.Fprintf(&b, "    { id = orderpoc_section_d.%s, position = %d },\n", it.name, it.pos)
			case it.kind == "rule" && it.section == "":
				fmt.Fprintf(&b, "    { id = orderpoc_rule_d.%s, position = %d },\n", it.name, it.pos)
			}
		}
		b.WriteString("  ]\n}\n")
	}
	return b.String()
}

func targetD(extra ...itemD) []itemD {
	return append([]itemD{
		rd("allow_admins", 10), rd("block_tor", 20),
		sd("engineering", 30), rdIn("engineering", "github", 10), rdIn("engineering", "ssh_bastion", 20),
		rd("default_deny", 40),
	}, extra...)
}

const targetOrderD = "allow_admins,block_tor,[engineering:github,ssh_bastion],default_deny"

// checkSection checks a section's rules, in live order, wherever the section
// sits at the top level.
func (e env) checkSection(policy, section, want string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		p, err := e.client.Snapshot(policy)
		if err != nil {
			return err
		}
		for _, it := range p.Items {
			if it.Section == nil || it.Section.Name != section {
				continue
			}
			var got []string
			for _, r := range it.Section.Rules {
				got = append(got, r.Name)
			}
			if strings.Join(got, ",") != want {
				return fmt.Errorf("section %s:\n  got  %s\n  want %s", section, strings.Join(got, ","), want)
			}
			return nil
		}
		return fmt.Errorf("no section %s", section)
	}
}

func (e env) checkTopLevel(policy string, names ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		p, err := e.client.Snapshot(policy)
		if err != nil {
			return err
		}
		top := map[string]bool{}
		for _, it := range p.Items {
			top[it.Name()] = true
		}
		for _, n := range names {
			if !top[n] {
				return fmt.Errorf("%s is not at the top level", n)
			}
		}
		return nil
	}
}

func TestPolicyD_Lifecycle(t *testing.T) {
	e := newEnv(t, positionsExt...)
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
	update := func(addr string) plancheck.PlanCheck {
		return plancheck.ExpectResourceAction(addr, plancheck.ResourceActionUpdate)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyD(e, true, targetD()...),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", targetOrderD),
					keep("allow_admins", "block_tor", "engineering", "github", "ssh_bastion", "default_deny"),
				),
			},
			{
				// Insert: the rule is created at the bottom, then the policy
				// places it. Only the new rule and the policy change.
				PreConfig: e.truncate(),
				Config: policyD(e, true, rd("allow_admins", 10), rd("block_pastebin", 15), rd("block_tor", 20),
					sd("engineering", 30), rdIn("engineering", "github", 10), rdIn("engineering", "ssh_bastion", 20), rd("default_deny", 40)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_rule_d.block_pastebin", plancheck.ResourceActionCreate),
					update("orderpoc_policy_d.web"), noop("orderpoc_section_d.engineering"), noop("orderpoc_rule_d.block_tor"),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_pastebin,block_tor,[engineering:github,ssh_bastion],default_deny"),
					keep("allow_admins", "block_tor"),
					e.checkWrites(t, "CreateRuleAt/extension", "PlaceRule/extension"),
				),
			},
			{
				// Reorder: one number changes; where the line is written does
				// not matter.
				PreConfig: e.truncate(),
				Config: policyD(e, true, rd("allow_admins", 10), rd("block_tor", 20), rd("block_pastebin", 25),
					sd("engineering", 30), rdIn("engineering", "github", 10), rdIn("engineering", "ssh_bastion", 20), rd("default_deny", 40)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					update("orderpoc_policy_d.web"), noop("orderpoc_rule_d.block_pastebin"), noop("orderpoc_section_d.engineering"),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_tor,block_pastebin,[engineering:github,ssh_bastion],default_deny"),
					keep("block_pastebin"),
					e.checkWrites(t, "PlaceRule/extension"),
				),
			},
			{
				// Move into a section: the policy stops listing it and the
				// section lists it. The section pulls it in; the policy has
				// nothing left to do.
				PreConfig: e.truncate(),
				Config: policyD(e, true, rd("allow_admins", 10), rd("block_pastebin", 25), sd("engineering", 30),
					rdIn("engineering", "github", 10), rdIn("engineering", "block_tor", 15), rdIn("engineering", "ssh_bastion", 20), rd("default_deny", 40)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					update("orderpoc_policy_d.web"), update("orderpoc_section_d.engineering"), noop("orderpoc_rule_d.block_tor"),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_pastebin,[engineering:github,block_tor,ssh_bastion],default_deny"),
					keep("block_tor"),
					e.checkWrites(t, "PlaceRule/extension"),
				),
			},
			{
				// Edit content: only the rule changes, no placement call.
				PreConfig: e.truncate(),
				Config: strings.Replace(policyD(e, true, rd("allow_admins", 10), rd("block_pastebin", 25), sd("engineering", 30),
					rdIn("engineering", "github", 10), rdIn("engineering", "block_tor", 15), rdIn("engineering", "ssh_bastion", 20), rd("default_deny", 40)),
					"name   = \"github\"\n  action = \"allow\"", "name   = \"github\"\n  action = \"block\"", 1),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					update("orderpoc_rule_d.github"), noop("orderpoc_policy_d.web"), noop("orderpoc_section_d.engineering"),
				}},
				Check: resource.ComposeTestCheckFunc(
					keep("github"),
					e.checkWrites(t, "UpdateRule/core"),
				),
			},
			{
				// Swap two rules of a section: one container places both, so
				// it parks one to free its spot.
				Config: policyD(e, true, rd("allow_admins", 10), rd("block_pastebin", 25), sd("engineering", 30),
					rdIn("engineering", "ssh_bastion", 10), rdIn("engineering", "block_tor", 15), rdIn("engineering", "github", 20), rd("default_deny", 40)),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_pastebin,[engineering:ssh_bastion,block_tor,github],default_deny"),
					keep("ssh_bastion", "github"),
				),
			},
			{
				// Rotate three at the top level.
				Config: policyD(e, true, sd("engineering", 10), rdIn("engineering", "ssh_bastion", 10), rdIn("engineering", "block_tor", 15),
					rdIn("engineering", "github", 20), rd("allow_admins", 25), rd("block_pastebin", 30), rd("default_deny", 40)),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "[engineering:ssh_bastion,block_tor,github],allow_admins,block_pastebin,default_deny"),
					keep("engineering", "allow_admins", "block_pastebin"),
				),
			},
		},
	})
}

// The positions set the order, so the items can be written in any order.
func TestPolicyD_WrittenInAnyOrder(t *testing.T) {
	e := newEnv(t, positionsExt...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{{
			Config: policyD(e, true, rd("b", 20), sd("s", 30), rdIn("s", "y", 20), rdIn("s", "x", 10), rd("a", 10)),
			Check:  e.checkOrder("web", "a,b,[s:x,y]"),
		}},
	})
}

// Moving a line to its new place and changing its number in one edit is one
// placement; moving lines without changing numbers is no change at all.
func TestPolicyD_MoveAndRenumber(t *testing.T) {
	e := newEnv(t, positionsExt...)
	moved := []itemD{rd("block_tor", 20), sd("engineering", 30), rdIn("engineering", "github", 10),
		rdIn("engineering", "ssh_bastion", 20), rd("default_deny", 40), rd("allow_admins", 50)}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyD(e, true, targetD()...)},
			{
				PreConfig: e.truncate(),
				Config:    policyD(e, true, moved...),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_policy_d.web", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_rule_d.allow_admins", plancheck.ResourceActionNoop),
					plancheck.ExpectResourceAction("orderpoc_section_d.engineering", plancheck.ResourceActionNoop),
					// The plan is one entry, under the rule's name: that is what
					// the shape of placements is for.
					changesOnly{"orderpoc_policy_d.web", []string{"allow_admins"}},
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_tor,[engineering:github,ssh_bastion],default_deny,allow_admins"),
					e.checkWrites(t, "PlaceRule/extension"),
				),
			},
			{
				// The same items written in another order.
				Config: policyD(e, true, rd("allow_admins", 50), rd("default_deny", 40), sd("engineering", 30),
					rdIn("engineering", "ssh_bastion", 20), rdIn("engineering", "github", 10), rd("block_tor", 20)),
				PlanOnly: true,
			},
		},
	})
}

// A rule deleted in the UI is created again by its resource with a new id. The
// container must place it: placements carries the item, not only its name and
// position, so the new id shows as a change and the container updates.
func TestPolicyD_RecreatedRuleIsPlaced(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := policyD(e, true, targetD()...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				PreConfig: func() {
					if err := e.client.DeleteRule("web", e.idOf("web", "block_tor")); err != nil {
						t.Fatal(err)
					}
				},
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_rule_d.block_tor", plancheck.ResourceActionCreate),
					plancheck.ExpectResourceAction("orderpoc_policy_d.web", plancheck.ResourceActionUpdate),
					changesOnly{"orderpoc_policy_d.web", []string{"block_tor"}},
				}},
				Check: e.checkOrder("web", targetOrderD),
			},
		},
	})
}

func TestPolicyD_ListErrors(t *testing.T) {
	cases := map[string]struct {
		items []itemD
		edit  func(string) string
		want  string
	}{
		"position used twice": {
			items: []itemD{rd("a", 10), rd("b", 10)},
			want:  `Position used twice`,
		},
		"item listed twice": {
			items: []itemD{rd("a", 10)},
			edit: func(s string) string {
				return strings.Replace(s, "{ id = orderpoc_rule_d.a, position = 10 },", "{ id = orderpoc_rule_d.a, position = 10 },\n    { id = orderpoc_rule_d.a, position = 20 },", 1)
			},
			want: `(?s)Name used twice.*one item is listed twice`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, positionsExt...)
			cfg := policyD(e, true, tc.items...)
			if tc.edit != nil {
				cfg = tc.edit(cfg)
			}
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: factories,
				Steps:                    []resource.TestStep{{Config: cfg, PlanOnly: true, ExpectError: regexp.MustCompile(tc.want)}},
			})
		})
	}
}

func TestPolicyD_StraysAreDeleted(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := policyD(e, true, targetD()...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				// Made in the UI: a top-level rule, a rule inside a managed
				// section, and a section with a rule of its own.
				PreConfig: func() {
					pos := func(n int64) *int64 { return &n }
					must := func(err error) {
						if err != nil {
							t.Fatal(err)
						}
					}
					_, err := e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_rule", Action: "allow", Enabled: true}, "", pos(25))
					must(err)
					_, err = e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_eng", Action: "allow", Enabled: true}, e.idOf("web", "engineering"), pos(15))
					must(err)
					sec, err := e.client.CreateSectionAt("web", mockapi.SectionInput{Name: "ui_section"}, pos(35))
					must(err)
					_, err = e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_in_section", Action: "allow", Enabled: true}, sec.ID, pos(10))
					must(err)
					e.truncate()()
				},
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_policy_d.web", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_section_d.engineering", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_rule_d.github", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", targetOrderD),
					e.checkWrites(t, "DeleteRule/core", "DeleteRule/core", "DeleteRule/core", "DeleteSection/core"),
				),
			},
		},
	})
}

func TestPolicyD_DefinedButUnlisted(t *testing.T) {
	e := newEnv(t, positionsExt...)
	ids := map[string]string{}
	unlisted := regexp.MustCompile(`(?s)Item defined but not listed.*orderpoc_rule_d "audit"`)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{
				// No list mentions it. The plan that creates it cannot know
				// that (its id is unknown); it is created at the bottom, and
				// the next plan fails instead of deleting it.
				Config:      policyD(e, true, targetD(rdLoose("audit"))...),
				ExpectError: unlisted,
			},
			{
				// Listing it fixes it in one apply: the section takes it, so
				// the policy neither fails nor deletes it.
				Config: policyD(e, true, targetD(rdIn("engineering", "audit", 30))...),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_tor,[engineering:github,ssh_bastion,audit],default_deny"),
					e.keepsID("web", "audit", ids),
				),
			},
			{
				// Dropped from the section's list while its resource stays: it
				// is left in the section, and the next plan fails.
				Config:      policyD(e, true, targetD(rdLoose("audit"))...),
				ExpectError: unlisted,
			},
			{
				// It was never deleted and recreated.
				Config: policyD(e, true, targetD(rdIn("engineering", "audit", 30))...),
				Check:  e.keepsID("web", "audit", ids),
			},
		},
	})
}

func TestPolicyD_CrossResourceChecks(t *testing.T) {
	inject := func(cfg, after, line string) string { return strings.Replace(cfg, after, after+"\n"+line, 1) }
	contractors := "resource \"orderpoc_section_d\" \"contractors\" {\n  policy = \"web\"\n  name   = \"contractors\"\n}\n"

	t.Run("item listed by two containers", func(t *testing.T) {
		e := newEnv(t, positionsExt...)
		cfg := policyD(e, true, targetD()...)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{
				{Config: cfg},
				{
					Config:      inject(cfg, "    { id = orderpoc_section_d.engineering, position = 30 },", "    { id = orderpoc_rule_d.github, position = 35 },"),
					ExpectError: regexp.MustCompile(`Item listed by two containers`),
				},
			},
		})
	})

	plan := func(name string, cfg func(env) string, want string, sectionsOnly bool) {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, positionsExt...)
			if sectionsOnly {
				e.extraProvider = "  management = \"sections\"\n"
			}
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: factories,
				Steps:                    []resource.TestStep{{Config: cfg(e), PlanOnly: true, ExpectError: regexp.MustCompile(want)}},
			})
		})
	}
	plan("two policy resources", func(e env) string {
		// A copy of the policy resource, listing the same section.
		return policyD(e, true, targetD()...) + "resource \"orderpoc_policy_d\" \"again\" {\n  policy = \"web\"\n  items  = [{ id = orderpoc_section_d.engineering, position = 30 }]\n}\n"
	}, `Two policy resources for one policy`, false)
	plan("section the policy does not list", func(e env) string {
		return policyD(e, true, targetD()...) + contractors
	}, `(?s)Section not listed by the policy.*"contractors"`, false)
	plan("section inside a section", func(e env) string {
		cfg := policyD(e, true, targetD()...) + contractors
		cfg = inject(cfg, "    { id = orderpoc_rule_d.ssh_bastion, position = 20 },", "    { id = orderpoc_section_d.contractors, position = 30 },")
		return inject(cfg, "    { id = orderpoc_section_d.engineering, position = 30 },", "    { id = orderpoc_section_d.contractors, position = 35 },")
	}, `(?s)Item of the wrong type.*"contractors" is a section, but this container holds only rules`, false)
	plan("item of another policy", func(e env) string {
		cfg := policyD(e, true, targetD()...) + "resource \"orderpoc_rule_d\" \"elsewhere\" {\n  policy = \"other\"\n  name   = \"elsewhere\"\n  action = \"allow\"\n}\n"
		return inject(cfg, "    { id = orderpoc_section_d.engineering, position = 30 },", "    { id = orderpoc_rule_d.elsewhere, position = 35 },")
	}, `(?s)Item of another policy.*"elsewhere".*"other"`, false)
	plan("policy resource when managing sections", func(e env) string {
		return policyD(e, true, targetD()...)
	}, `Policy resource not allowed`, true)
}

func TestPolicyD_ManagingSections(t *testing.T) {
	e := newEnv(t, positionsExt...)
	e.extraProvider = "  management = \"sections\"\n"
	items := []itemD{
		sd("engineering", 0), rdIn("engineering", "github", 10), rdIn("engineering", "ssh_bastion", 20),
		sd("finance", 0), rdIn("finance", "payroll", 10),
	}
	cfg := policyD(e, false, items...)
	pos := func(n int64) *int64 { return &n }
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{
				// The policy already has a top-level rule and a section of its
				// own; managing two sections leaves them alone.
				PreConfig: func() {
					if _, err := e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_top", Action: "block", Enabled: true}, "", pos(10)); err != nil {
						t.Fatal(err)
					}
					sec, err := e.client.CreateSectionAt("web", mockapi.SectionInput{Name: "legacy"}, pos(20))
					if err != nil {
						t.Fatal(err)
					}
					if _, err := e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "legacy_rule", Action: "allow", Enabled: true}, sec.ID, pos(10)); err != nil {
						t.Fatal(err)
					}
				},
				Config: cfg,
				Check: resource.ComposeTestCheckFunc(
					e.checkSection("web", "engineering", "github,ssh_bastion"),
					e.checkSection("web", "finance", "payroll"),
					e.checkSection("web", "legacy", "legacy_rule"),
					e.checkTopLevel("web", "ui_top"),
				),
			},
			{
				// A rule made in a managed section is deleted; one made at the
				// top level is not.
				PreConfig: func() {
					if _, err := e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_eng", Action: "allow", Enabled: true}, e.idOf("web", "engineering"), pos(15)); err != nil {
						t.Fatal(err)
					}
					if _, err := e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_top2", Action: "allow", Enabled: true}, "", nil); err != nil {
						t.Fatal(err)
					}
				},
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_section_d.engineering", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_section_d.finance", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkSection("web", "engineering", "github,ssh_bastion"),
					e.checkTopLevel("web", "ui_top", "ui_top2"),
				),
			},
			{
				// A rule no section lists stays at the bottom of the policy.
				// The plan warns but cannot fail: the section that will list
				// it is planned after the rule, so the rule cannot tell.
				Config: policyD(e, false, append(items, rdLoose("audit"))...),
				Check:  e.checkTopLevel("web", "audit"),
			},
			{
				Config: policyD(e, false, append(items, rdIn("finance", "audit", 20))...),
				Check:  e.checkSection("web", "finance", "payroll,audit"),
			},
		},
	})
}

func TestPolicyD_DeletingSections(t *testing.T) {
	t.Run("keeping its rules: one apply", func(t *testing.T) {
		e := newEnv(t, positionsExt...)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{
				{Config: policyD(e, true, targetD()...)},
				{
					Config: policyD(e, true, rd("allow_admins", 10), rd("block_tor", 20), rd("github", 30), rd("ssh_bastion", 35), rd("default_deny", 40)),
					Check:  e.checkOrder("web", "allow_admins,block_tor,github,ssh_bastion,default_deny"),
				},
			},
		})
	})
	t.Run("with its rules: one apply", func(t *testing.T) {
		e := newEnv(t, positionsExt...)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{
				{Config: policyD(e, true, targetD()...)},
				{
					Config: policyD(e, true, rd("allow_admins", 10), rd("block_tor", 20), rd("default_deny", 40)),
					Check:  e.checkOrder("web", "allow_admins,block_tor,default_deny"),
				},
			},
		})
	})
}

// A rule leaves a section for the top level while the section gives its old
// position to another rule. The section applies first and the rule still
// holds the spot, so the section parks the rule it no longer lists; the policy
// then takes it.
func TestPolicyD_MoveOutAndReusePosition(t *testing.T) {
	e := newEnv(t, positionsExt...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyD(e, true, targetD()...)},
			{
				Config: policyD(e, true, rd("allow_admins", 10), rd("block_tor", 20), sd("engineering", 30),
					rdIn("engineering", "ssh_bastion", 10), rd("github", 35), rd("default_deny", 40)),
				Check: e.checkOrder("web", "allow_admins,block_tor,[engineering:ssh_bastion],github,default_deny"),
			},
		},
	})
}

func TestPolicyD_NeedsPositionsExtension(t *testing.T) {
	e := newEnv(t)
	cfg := strings.Replace(policyD(e, true, targetD()...), `extensions = ["positions"]`, `extensions = []`, 1)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps:                    []resource.TestStep{{Config: cfg, PlanOnly: true, ExpectError: regexp.MustCompile(`needs the positions extension`)}},
	})
}

func TestPolicyD_Import(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := policyD(e, true, targetD()...)
	id := func(name string) resource.ImportStateIdFunc {
		return func(*terraform.State) (string, error) { return "web/" + e.idOf("web", name), nil }
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{Config: cfg, ResourceName: "orderpoc_rule_d.github", ImportState: true, ImportStateVerify: true, ImportStateIdFunc: id("github")},
			{Config: cfg, ResourceName: "orderpoc_section_d.engineering", ImportState: true, ImportStateVerify: true, ImportStateIdFunc: id("engineering")},
			{Config: cfg, ResourceName: "orderpoc_policy_d.web", ImportState: true, ImportStateVerify: true, ImportStateId: "web"},
		},
	})
}

func TestPolicyD_ConcurrentWrites(t *testing.T) {
	e := newEnv(t, positionsExt...)
	e.extraProvider = "  write_delay_ms = 30\n"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyD(e, true, targetD()...),
				Check:  e.checkOrder("web", targetOrderD),
			},
		},
	})
}

func TestPolicyD_ReadsAcrossPages(t *testing.T) {
	e := newEnv(t, positionsExt...)
	e.extraProvider = "  page_size_cap = 2\n"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: policyD(e, true, targetD()...), Check: e.checkOrder("web", targetOrderD)},
			{
				Config: policyD(e, true, rd("allow_admins", 10), rd("block_pastebin", 15), rd("block_tor", 20),
					sd("engineering", 30), rdIn("engineering", "github", 10), rdIn("engineering", "ssh_bastion", 20), rd("default_deny", 40)),
				Check: e.checkOrder("web", "allow_admins,block_pastebin,block_tor,[engineering:github,ssh_bastion],default_deny"),
			},
		},
	})
}
