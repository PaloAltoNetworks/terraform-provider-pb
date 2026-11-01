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

// itemD is one item of an option D container: a rule, or a section with rules.
type itemD struct {
	kind        string // "rule" or "section"
	name        string
	action      string
	description string
	pos         int64
	rules       []itemD
}

func rd(name string, pos int64) itemD {
	return itemD{kind: "rule", name: name, action: actionFor(name), pos: pos}
}
func sd(name string, pos int64, rules ...itemD) itemD {
	return itemD{kind: "section", name: name, pos: pos, rules: rules}
}
func (i itemD) with(action string) itemD { i.action = action; return i }

// ruleHCL is a rule as written inline.
func (i itemD) ruleHCL() string {
	desc := ""
	if i.description != "" {
		desc = fmt.Sprintf("description = %q, ", i.description)
	}
	return fmt.Sprintf("{ name = %q, %saction = %q, position = %d }", i.name, desc, i.action, i.pos)
}

func (i itemD) rulesHCL(indent string) string {
	var lines []string
	for _, r := range i.rules {
		lines = append(lines, indent+r.ruleHCL()+",")
	}
	return strings.Join(lines, "\n")
}

// itemHCL is an item of the policy.
func (i itemD) itemHCL() string {
	if i.kind == "rule" {
		return "{ rule = " + i.ruleHCL() + " }"
	}
	return fmt.Sprintf("{ section = { name = %q, position = %d, rules = [\n%s\n    ] } }", i.name, i.pos, i.rulesHCL("      "))
}

// policyD renders a whole-policy configuration: one orderpoc_policy_d.
func policyD(e env, items ...itemD) string {
	var lines []string
	for _, i := range items {
		lines = append(lines, "    "+i.itemHCL()+",")
	}
	return e.provider(positionsExt...) +
		fmt.Sprintf("resource \"orderpoc_policy_d\" \"web\" {\n  policy = \"web\"\n  items = [\n%s\n  ]\n}\n", strings.Join(lines, "\n"))
}

// sectionsD renders a sections-only configuration: one orderpoc_section_d for
// each section given.
func sectionsD(e env, sections ...itemD) string {
	e.extraProvider = "  management = \"sections\"\n"
	var b strings.Builder
	b.WriteString(e.provider(positionsExt...))
	for _, s := range sections {
		fmt.Fprintf(&b, "resource \"orderpoc_section_d\" %q {\n  policy = \"web\"\n  name   = %q\n  rules = [\n%s\n  ]\n}\n",
			s.name, s.name, s.rulesHCL("    "))
	}
	return b.String()
}

func targetD() []itemD {
	return []itemD{
		rd("allow_admins", 10), rd("block_tor", 20),
		sd("engineering", 30, rd("github", 10), rd("ssh_bastion", 20)),
		rd("default_deny", 40),
	}
}

const targetOrderD = "allow_admins,block_tor,[engineering:github,ssh_bastion],default_deny"

// with returns the target with items replaced by name or added, written in
// position order as the configuration requires.
func withD(over ...itemD) []itemD {
	out := targetD()
	for _, o := range over {
		replaced := false
		for i := range out {
			if out[i].name == o.name {
				out[i], replaced = o, true
			}
		}
		if !replaced {
			out = append(out, o)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].pos < out[j].pos })
	return out
}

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

func onlyPolicy(keys ...string) plancheck.PlanCheck {
	return changesOnly{"orderpoc_policy_d.web", keys}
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
	withPastebin := withD(rd("block_pastebin", 15))
	moved := func(over ...itemD) []itemD { // allow_admins 10 -> 50, line moved to its new place
		out := []itemD{}
		for _, i := range withPastebin {
			if i.name != "allow_admins" {
				out = append(out, i)
			}
		}
		out = append(out, rd("allow_admins", 50))
		for _, o := range over {
			for i := range out {
				if out[i].name == o.name {
					out[i] = o
				}
			}
		}
		return out
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyD(e, targetD()...),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", targetOrderD),
					keep("allow_admins", "block_tor", "engineering", "github", "ssh_bastion", "default_deny"),
				),
			},
			{
				// Insert: created directly at its position, never live anywhere
				// else, and not touched again. One entry in the plan.
				PreConfig: e.truncate(),
				Config:    policyD(e, withPastebin...),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_policy_d.web", plancheck.ResourceActionUpdate),
					onlyPolicy("block_pastebin"),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,block_pastebin,block_tor,[engineering:github,ssh_bastion],default_deny"),
					e.checkWrites(t, "CreateRuleAt/extension"),
				),
			},
			{
				// Change a number and move the line, in one edit: one apply, one
				// placement, one entry in the plan.
				PreConfig:        e.truncate(),
				Config:           policyD(e, moved()...),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{onlyPolicy("allow_admins")}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,block_tor,[engineering:github,ssh_bastion],default_deny,allow_admins"),
					keep("allow_admins"),
					e.checkWrites(t, "PlaceRule/extension"),
				),
			},
			{
				// Change a rule's content, inside the section: one entry (the
				// section), one UpdateRule, same id.
				PreConfig:        e.truncate(),
				Config:           policyD(e, moved(sd("engineering", 30, rd("github", 10).with("block"), rd("ssh_bastion", 20)))...),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{onlyPolicy("engineering")}},
				Check: resource.ComposeTestCheckFunc(
					keep("github"),
					e.checkWrites(t, "UpdateRule/core"),
				),
			},
			{
				// Rename: the name is the identity, so the rule is deleted and
				// created again, with a new id.
				PreConfig: e.truncate(),
				Config: policyD(e, rd("block_pastebin", 15), rd("block_tor", 20),
					sd("engineering", 30, rd("github", 10).with("block"), rd("ssh_bastion", 20)),
					rd("default_deny", 40), rd("allow_admins2", 50)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{onlyPolicy("allow_admins", "allow_admins2")}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,block_tor,[engineering:github,ssh_bastion],default_deny,allow_admins2"),
					e.checkWrites(t, "DeleteRule/core", "CreateRuleAt/extension"),
				),
			},
			{
				// Swap two rules of a section: one container places both, so it
				// parks one to free its spot.
				Config: policyD(e, rd("block_pastebin", 15), rd("block_tor", 20),
					sd("engineering", 30, rd("ssh_bastion", 10), rd("github", 20).with("block")),
					rd("default_deny", 40), rd("allow_admins2", 50)),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_pastebin,block_tor,[engineering:ssh_bastion,github],default_deny,allow_admins2"),
					keep("github", "ssh_bastion"),
				),
			},
			{
				// Rotate three at the top level.
				Config: policyD(e, sd("engineering", 10, rd("ssh_bastion", 10), rd("github", 20).with("block")),
					rd("allow_admins2", 20), rd("block_pastebin", 30), rd("block_tor", 40), rd("default_deny", 50)),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "[engineering:ssh_bastion,github],allow_admins2,block_pastebin,block_tor,default_deny"),
					keep("engineering"),
				),
			},
		},
	})
}

func TestPolicyD_Sections(t *testing.T) {
	e := newEnv(t, positionsExt...)
	ids := map[string]string{}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyD(e, rd("allow_admins", 10), sd("engineering", 30, rd("github", 10), rd("ssh_bastion", 20))),
				Check:  e.checkOrder("web", "allow_admins,[engineering:github,ssh_bastion]"),
			},
			{
				// A new section and a rule moved into it: the rule keeps its id,
				// because it is the only rule of that name.
				PreConfig: e.truncate(),
				Config: policyD(e, rd("allow_admins", 10),
					sd("engineering", 30, rd("github", 10)),
					sd("ops", 40, rd("ssh_bastion", 10))),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,[engineering:github],[ops:ssh_bastion]"),
					e.keepsID("web", "ssh_bastion", ids),
					e.checkWrites(t, "CreateSectionAt/extension", "PlaceRule/extension"),
				),
			},
			{
				// Moved back out to the top level: still the same rule.
				PreConfig: e.truncate(),
				Config: policyD(e, rd("allow_admins", 10), rd("ssh_bastion", 20),
					sd("engineering", 30, rd("github", 10)), sd("ops", 40)),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,ssh_bastion,[engineering:github],[ops:]"),
					e.keepsID("web", "ssh_bastion", ids),
					e.checkWrites(t, "PlaceRule/extension"),
				),
			},
			{
				// A section is deleted with the rules it holds.
				PreConfig: e.truncate(),
				Config:    policyD(e, rd("allow_admins", 10), rd("ssh_bastion", 20), sd("engineering", 30, rd("github", 10))),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,ssh_bastion,[engineering:github]"),
					e.checkWrites(t, "DeleteSection/core"),
				),
			},
			{
				PreConfig: e.truncate(),
				Config:    policyD(e, rd("allow_admins", 10), rd("ssh_bastion", 20)),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,ssh_bastion"),
					e.checkWrites(t, "DeleteRule/core", "DeleteSection/core"),
				),
			},
		},
	})
}

// Removing a section while its rules stay: they move to the top level and the
// section, empty by then, is deleted, all in one apply and with the ids kept.
func TestPolicyD_DeleteSectionKeepRules(t *testing.T) {
	e := newEnv(t, positionsExt...)
	ids := map[string]string{}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{
				Config: policyD(e, rd("allow_admins", 10), sd("engineering", 30, rd("github", 10), rd("ssh_bastion", 20))),
				Check:  e.keepsID("web", "github", ids),
			},
			{
				PreConfig: e.truncate(),
				Config:    policyD(e, rd("allow_admins", 10), rd("github", 35), rd("ssh_bastion", 36)),
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "allow_admins,github,ssh_bastion"),
					e.keepsID("web", "github", ids),
					e.checkWrites(t, "PlaceRule/extension", "PlaceRule/extension", "DeleteSection/core"),
				),
			},
		},
	})
}

// The file must read in position order, in the policy and in each section. It
// is an error, and it never costs a second apply: see TestPolicyD_MoveAndRenumber.
func TestPolicyD_WrittenOutOfOrder(t *testing.T) {
	for name, items := range map[string][]itemD{
		"top level": {rd("b", 20), rd("a", 10)},
		"section":   {sd("s", 10, rd("y", 20), rd("x", 10))},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, positionsExt...)
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: factories,
				Steps: []resource.TestStep{{
					Config:      policyD(e, items...),
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(`(?s)Items out of order.*\(position 10\) is written after\s+"\w+" \(position 20\)`),
				}},
			})
		})
	}
}

// Moving a line to its new place and changing its number is one edit, one apply,
// one placement call and one entry in the plan. This is what lets the order of
// the lines be enforced: the author never needs a second apply to satisfy it.
func TestPolicyD_MoveAndRenumber(t *testing.T) {
	e := newEnv(t, positionsExt...)
	moved := []itemD{rd("block_tor", 20), sd("engineering", 30, rd("github", 10), rd("ssh_bastion", 20)), rd("default_deny", 40), rd("allow_admins", 50)}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{Config: policyD(e, targetD()...)},
			{
				PreConfig: e.truncate(),
				Config:    policyD(e, moved...),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_policy_d.web", plancheck.ResourceActionUpdate),
					onlyPolicy("allow_admins"),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", "block_tor,[engineering:github,ssh_bastion],default_deny,allow_admins"),
					e.checkWrites(t, "PlaceRule/extension"),
				),
			},
			{
				// Applied once: nothing is left to do.
				Config:   policyD(e, moved...),
				PlanOnly: true,
			},
			{
				// Renumbering without moving the line is the edit the file
				// refuses, even though the server would take it.
				Config: policyD(e, rd("block_tor", 20), sd("engineering", 30, rd("github", 10), rd("ssh_bastion", 20)),
					rd("allow_admins", 25), rd("default_deny", 40)),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Items out of order`),
			},
			{
				// A valid config last: the test destroys with the last one.
				Config: policyD(e, moved...),
			},
		},
	})
}

// A rule made in the UI at the top level, one inside a section, and a section
// with a rule of its own are the policy's strays: it owns everything in it, so
// apply deletes them.
func TestPolicyD_Strays(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := policyD(e, targetD()...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{Config: cfg},
			{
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
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", targetOrderD),
					e.checkWrites(t, "DeleteRule/core", "DeleteRule/core", "DeleteRule/core", "DeleteSection/core"),
				),
			},
		},
	})
}

// A rule changed in the UI is drift in the plan, one entry, and apply puts it back.
func TestPolicyD_Drift(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := policyD(e, targetD()...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				PreConfig: func() {
					in := mockapi.RuleInput{Name: "allow_admins", Action: "block", Enabled: true}
					if _, err := e.client.UpdateRule("web", e.idOf("web", "allow_admins"), in); err != nil {
						t.Fatal(err)
					}
					if _, err := e.client.PlaceRule("web", e.idOf("web", "default_deny"), "", 45); err != nil {
						t.Fatal(err)
					}
					e.truncate()()
				},
				Config: cfg,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					onlyPolicy("allow_admins", "default_deny"),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkOrder("web", targetOrderD),
					e.checkWrites(t, "UpdateRule/core", "PlaceRule/extension"),
				),
			},
		},
	})
}

// A rule deleted in the UI is created again by the container, at its position.
// Its id is new, so the plan shows it: placements carries the id, not only the
// name and position.
func TestPolicyD_RuleDeletedInTheUI(t *testing.T) {
	for name, tc := range map[string]struct{ rule, key string }{
		"at the top level":   {"block_tor", "block_tor"},
		"inside the section": {"github", "engineering"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, positionsExt...)
			cfg := policyD(e, targetD()...)
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: factories,
				CheckDestroy:             destroyLeavesEmpty(e),
				Steps: []resource.TestStep{
					{Config: cfg},
					{
						PreConfig: func() {
							if err := e.client.DeleteRule("web", e.idOf("web", tc.rule)); err != nil {
								t.Fatal(err)
							}
							e.truncate()()
						},
						Config: cfg,
						ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
							plancheck.ExpectResourceAction("orderpoc_policy_d.web", plancheck.ResourceActionUpdate),
							onlyPolicy(tc.key),
						}},
						Check: resource.ComposeTestCheckFunc(
							e.checkOrder("web", targetOrderD),
							e.checkWrites(t, "CreateRuleAt/extension"),
						),
					},
				},
			})
		})
	}
}

// A rule moved into the position another item is leaving: it is created at a
// free position and placed once the other has moved.
func TestPolicyD_TieDuringApply(t *testing.T) {
	e := newEnv(t, positionsExt...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{Config: policyD(e, rd("a", 10), rd("b", 20), rd("c", 30)), Check: e.checkOrder("web", "a,b,c")},
			{
				Config: policyD(e, rd("a", 10), rd("n", 20), rd("b", 25), rd("c", 30)),
				Check:  e.checkOrder("web", "a,n,b,c"),
			},
			{
				// Swap two numbers.
				Config: policyD(e, rd("n", 10), rd("a", 20), rd("b", 25), rd("c", 30)),
				Check:  e.checkOrder("web", "n,a,b,c"),
			},
		},
	})
}

// A rule leaves a section for the top level while the section gives its old
// position to another rule: the one apply parks and places them.
func TestPolicyD_MoveOutAndReusePosition(t *testing.T) {
	e := newEnv(t, positionsExt...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{Config: policyD(e, targetD()...)},
			{
				Config: policyD(e, rd("allow_admins", 10), rd("block_tor", 20), sd("engineering", 30, rd("ssh_bastion", 10)),
					rd("github", 35), rd("default_deny", 40)),
				Check: e.checkOrder("web", "allow_admins,block_tor,[engineering:ssh_bastion],github,default_deny"),
			},
		},
	})
}

func TestPolicyD_SchemaErrors(t *testing.T) {
	cases := map[string]struct{ items, want string }{
		"nothing in an item":                  {`{ }`, `Item must hold exactly one thing`},
		"a rule and a section in one item":    {`{ rule = { name = "a", action = "allow", position = 10 }, section = { name = "s", position = 20 } }`, `Item must hold exactly one thing`},
		"a rule needs a name":                 {`{ rule = { action = "allow", position = 10 } }`, `(?s)name.*is required`},
		"a rule needs an action":              {`{ rule = { name = "a", position = 10 } }`, `(?s)action.*is required`},
		"a rule needs a position":             {`{ rule = { name = "a", action = "allow" } }`, `(?s)position.*is required`},
		"an action must be allow or block":    {`{ rule = { name = "a", action = "permit", position = 10 } }`, `(?s)allow.*block`},
		"a position starts at one":            {`{ rule = { name = "a", action = "allow", position = 0 } }`, `(?s)position.*at least 1`},
		"a section needs a name":              {`{ section = { position = 10 } }`, `(?s)name.*is required`},
		"a section needs a position":          {`{ section = { name = "s" } }`, `(?s)position.*is required`},
		"two rules, one name":                 {`{ rule = { name = "a", action = "allow", position = 10 } }, { rule = { name = "a", action = "block", position = 20 } }`, `Name used twice`},
		"a rule and a section, one name":      {`{ rule = { name = "a", action = "allow", position = 10 } }, { section = { name = "a", position = 20 } }`, `Name used twice`},
		"two rules, one position":             {`{ rule = { name = "a", action = "allow", position = 10 } }, { rule = { name = "b", action = "block", position = 10 } }`, `Position used twice`},
		"a rule in a section needs an action": {`{ section = { name = "s", position = 10, rules = [{ name = "a", position = 10 }] } }`, `(?s)action.*is required`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, positionsExt...)
			cfg := e.provider(positionsExt...) + "resource \"orderpoc_policy_d\" \"web\" {\n  policy = \"web\"\n  items = [" + tc.items + "]\n}\n"
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: factories,
				Steps:                    []resource.TestStep{{Config: cfg, PlanOnly: true, ExpectError: regexp.MustCompile(tc.want)}},
			})
		})
	}
}

// Which resources a configuration may hold follows the provider's management setting.
func TestPolicyD_Management(t *testing.T) {
	policyIn := func(e env, mode string) string {
		e.extraProvider = mode
		return policyD(e, rd("a", 10))
	}
	t.Run("a policy resource when managing sections", func(t *testing.T) {
		e := newEnv(t, positionsExt...)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{{
				Config: policyIn(e, "  management = \"sections\"\n"), PlanOnly: true, ExpectError: regexp.MustCompile(`Policy resource not allowed`),
			}},
		})
	})
	t.Run("a section resource when managing the policy", func(t *testing.T) {
		e := newEnv(t, positionsExt...)
		cfg := strings.Replace(sectionsD(e, sd("s", 0, rd("a", 10))), `management = "sections"`, `management = "policy"`, 1)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps: []resource.TestStep{{
				Config: cfg, PlanOnly: true, ExpectError: regexp.MustCompile(`(?s)Section resource not allowed.*writes sections|Section resource not allowed`),
			}},
		})
	})
	t.Run("two policy resources for one policy", func(t *testing.T) {
		e := newEnv(t, positionsExt...)
		cfg := policyD(e, rd("a", 10)) +
			"resource \"orderpoc_policy_d\" \"again\" {\n  policy = \"web\"\n  items = [{ rule = { name = \"b\", action = \"allow\", position = 10 } }]\n}\n"
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: factories,
			Steps:                    []resource.TestStep{{Config: cfg, PlanOnly: true, ExpectError: regexp.MustCompile(`Two policy resources for one policy`)}},
		})
	})
}

// Managing some sections only: the rest of the policy is left alone.
func TestPolicyD_ManagingSections(t *testing.T) {
	e := newEnv(t, positionsExt...)
	pos := func(n int64) *int64 { return &n }
	ids := map[string]string{}
	eng := func(rules ...itemD) itemD { return sd("engineering", 0, rules...) }
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesUnmanaged(e),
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
				Config: sectionsD(e, eng(rd("github", 10), rd("ssh_bastion", 20)), sd("finance", 0, rd("payroll", 10))),
				Check: resource.ComposeTestCheckFunc(
					e.checkSection("web", "engineering", "github,ssh_bastion"),
					e.checkSection("web", "finance", "payroll"),
					e.checkSection("web", "legacy", "legacy_rule"),
					e.checkTopLevel("web", "ui_top"),
					e.keepsID("web", "github", ids),
				),
			},
			{
				// One entry in the plan for an insert, and the new rule goes
				// straight to its position.
				PreConfig: e.truncate(),
				Config:    sectionsD(e, eng(rd("github", 10), rd("audit", 15), rd("ssh_bastion", 20)), sd("finance", 0, rd("payroll", 10))),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					changesOnly{"orderpoc_section_d.engineering", []string{"audit"}},
					plancheck.ExpectResourceAction("orderpoc_section_d.finance", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkSection("web", "engineering", "github,audit,ssh_bastion"),
					e.checkWrites(t, "CreateRuleAt/extension"),
				),
			},
			{
				// A rule made in a managed section is deleted, and one made at the
				// top level is not.
				PreConfig: func() {
					if _, err := e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_eng", Action: "allow", Enabled: true}, e.idOf("web", "engineering"), pos(12)); err != nil {
						t.Fatal(err)
					}
					if _, err := e.client.CreateRuleAt("web", mockapi.RuleInput{Name: "ui_top2", Action: "allow", Enabled: true}, "", nil); err != nil {
						t.Fatal(err)
					}
					e.truncate()()
				},
				Config: sectionsD(e, eng(rd("github", 10), rd("audit", 15), rd("ssh_bastion", 20)), sd("finance", 0, rd("payroll", 10))),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("orderpoc_section_d.engineering", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("orderpoc_section_d.finance", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeTestCheckFunc(
					e.checkSection("web", "engineering", "github,audit,ssh_bastion"),
					e.checkTopLevel("web", "ui_top", "ui_top2"),
					e.checkWrites(t, "DeleteRule/core"),
				),
			},
			{
				// Content changed: the rule keeps its id.
				PreConfig: e.truncate(),
				Config:    sectionsD(e, eng(rd("github", 10).with("block"), rd("audit", 15), rd("ssh_bastion", 20)), sd("finance", 0, rd("payroll", 10))),
				Check: resource.ComposeTestCheckFunc(
					e.keepsID("web", "github", ids),
					e.checkWrites(t, "UpdateRule/core"),
				),
			},
		},
	})
}

// destroyLeavesUnmanaged checks that destroying a sections-only configuration
// removed its sections and rules and left what it never managed.
func destroyLeavesUnmanaged(e env) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got, _ := e.order("web"); got != "ui_top,[legacy:legacy_rule],ui_top2" {
			return fmt.Errorf("destroy left %q, want what was not managed: ui_top,[legacy:legacy_rule],ui_top2", got)
		}
		return nil
	}
}

func TestPolicyD_NeedsPositionsExtension(t *testing.T) {
	e := newEnv(t)
	cfg := strings.Replace(policyD(e, targetD()...), `extensions = ["positions"]`, `extensions = []`, 1)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps:                    []resource.TestStep{{Config: cfg, PlanOnly: true, ExpectError: regexp.MustCompile(`needs the positions extension`)}},
	})
}

// Importing a policy places everything in it with its content, so it matches
// what the same configuration builds: the state of an apply and of an import agree.
func TestPolicyD_Import(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := policyD(e, targetD()...)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg},
			{Config: cfg, ResourceName: "orderpoc_policy_d.web", ImportState: true, ImportStateVerify: true, ImportStateId: "web"},
		},
	})
}

// A policy whose items already exist, written inline: they are taken over by
// name, with the ids they have, and nothing is deleted or created.
func TestPolicyD_AdoptByImport(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := policyD(e, targetD()...)
	ids := map[string]string{}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{Config: cfg, Check: e.keepsID("web", "github", ids)},
			{
				// The state is dropped and rebuilt by an import: same ids, no writes.
				PreConfig:     e.truncate(),
				Config:        cfg,
				ResourceName:  "orderpoc_policy_d.web",
				ImportState:   true,
				ImportStateId: "web",
				Check:         e.checkWrites(t),
			},
		},
	})
}

func TestPolicyD_SectionImport(t *testing.T) {
	e := newEnv(t, positionsExt...)
	cfg := sectionsD(e, sd("engineering", 0, rd("github", 10), rd("ssh_bastion", 20)))
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{Config: cfg},
			{
				Config: cfg, ResourceName: "orderpoc_section_d.engineering", ImportState: true, ImportStateVerify: true,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return "web/" + e.idOf("web", "engineering"), nil },
			},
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
				Config: policyD(e, targetD()...),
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
		CheckDestroy:             destroyLeavesEmpty(e),
		Steps: []resource.TestStep{
			{Config: policyD(e, targetD()...), Check: e.checkOrder("web", targetOrderD)},
			{
				Config: policyD(e, withD(rd("block_pastebin", 15))...),
				Check:  e.checkOrder("web", "allow_admins,block_pastebin,block_tor,[engineering:github,ssh_bastion],default_deny"),
			},
		},
	})
}
