// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry. Keeping them here
// rather than in package accessanddatasection is what avoids an import cycle.
//
// The four standard tests — CRUD, import, drift, disappears — are not a generic
// checklist. Each is a bug this provider has shipped; the comment on each says
// which. They are written out here rather than hidden behind a helper so that
// adapting one is ordinary editing.
//
// They use resource.Test, so the cases run one after another. Switching to
// resource.ParallelTest is a per-resource decision: policy rules cannot, because
// creating them concurrently in one tenant makes the API fail with
// INTERNAL_ERROR: the API fails some concurrent rule creates.
package accessanddatasection_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/accessanddatasection"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

const (
	address  = "pb_access_and_data_section.test"
	typeName = "pb_access_and_data_section"
)

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges
// (the plan settles only via the plan modifier). Delete and the read after it
// are the framework's teardown
// and checkDestroy, which asks the API directly whether the object survived.
func TestAccAccessAndDataSection_CRUD(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			// create, read.
			{
				Config: configBasic(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("id", knownvalue.NotNull()),
					check("name", knownvalue.StringExact(name)),
					// NotNull, not 1: other rules make the number unreproducible.
				},
				// PostApplyPostRefresh, not PostApply: the refresh half is what
				// catches a Read reporting the server's value differently from
				// the way the plan expressed it.
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// update, read. An update and not a replacement.
			{
				Config: configUpdated(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("name", knownvalue.StringExact(name+"-updated")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Import: whatever the API accepts and never echoes cannot be recovered without
// prior state, so it must be declared rather than quietly diverging (#7). The
// ignore list is declared next to the resource, so the reason lives with the
// code that causes it.
func TestAccAccessAndDataSection_import(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: configBasic(name)},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: accessanddatasection.ImportIgnores(),
			},
		},
	})
}

// Drift mutates the object out of band; the next plan must propose putting it
// back. A Read that folds the response into prior state too generously reports
// no drift at all (#4). The assertion is ExpectResourceAction(Update) rather
// than a non-empty plan: if Read missed the change the plan is empty, and this
// says so.
func TestAccAccessAndDataSection_drift(t *testing.T) {
	name := acctest.RandName()
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configBasic(name),
				Check:  captureID(&id),
			},
			{
				PreConfig: func() {
					if id == "" {
						t.Fatal("drift: no id captured from the previous step")
					}
					if err := drift(context.Background(), acctest.APIClient(t), id); err != nil {
						t.Fatalf("drift: mutating %s (%s) out of band: %v", typeName, id, err)
					}
				},
				Config: configBasic(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Disappears deletes the object out of band; the next plan must propose
// recreating it rather than erroring.
func TestAccAccessAndDataSection_disappears(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configBasic(name),
				Check:  deleteOutOfBand(t),
				// The object is gone by the time the plan runs, so Terraform
				// proposes recreating it.
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func check(attribute string, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(address, tfjsonpath.New(attribute), want)
}

// captureID records the id from state so a later step can reach the object
// directly. The id is not known when the steps are built.
func captureID(into *string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[address]
		if !ok {
			return fmt.Errorf("%s not found in state", address)
		}
		*into = rs.Primary.Attributes["id"]
		return nil
	}
}

func deleteOutOfBand(t *testing.T) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[address]
		if !ok {
			return fmt.Errorf("%s not found in state", address)
		}
		id := rs.Primary.Attributes["id"]
		if err := deleteOne(context.Background(), acctest.APIClient(t), id); err != nil {
			return fmt.Errorf("deleting %s (%s) out of band: %w", typeName, id, err)
		}
		return nil
	}
}

// checkDestroy fails if any object of this type survived the test. It runs on
// every case, so a leak fails the suite rather than the next run. The client is
// built lazily: a test that skipped never asks for a token.
func checkDestroy(t *testing.T) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		ctx := context.Background()
		var c *client.Client

		for _, rs := range s.RootModule().Resources {
			if rs.Type != typeName {
				continue
			}
			if c == nil {
				c = acctest.APIClient(t)
			}
			id := rs.Primary.Attributes["id"]
			err := exists(ctx, c, id)
			if errors.Is(err, client.ErrNotFound) {
				continue
			}
			if err != nil {
				return fmt.Errorf("checking %s (%s) was destroyed: %w", typeName, id, err)
			}
			return fmt.Errorf("%s (%s) still exists", typeName, id)
		}
		return nil
	}
}

// Out-of-band operations. They go through the resource's own API client, so a
// broken client fails these too rather than hiding behind a second
// implementation.

func exists(ctx context.Context, c *client.Client, id string) error {
	_, err := accessanddatasection.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return accessanddatasection.NewAPI(c).Delete(ctx, id)
}

// Renames the section behind Terraform's back so the next plan has something to
// correct.
func drift(ctx context.Context, c *client.Client, id string) error {
	api := accessanddatasection.NewAPI(c)
	if _, err := api.Read(ctx, id); err != nil {
		return fmt.Errorf("reading before drift: %w", err)
	}
	return api.Update(ctx, id, accessanddatasection.Body{Name: "renamed out of band"})
}

// A section resource needs the provider set to manage sections one by one.
const providerBlock = `
provider "pb" {
  policy_management = { access_and_data = "sections" }
}
`

func configBasic(name string) string {
	return providerBlock + fmt.Sprintf(`
resource "pb_access_and_data_section" "test" {
  name = %[1]q
}
`, name)
}

// name is the only mutable attribute of the section itself. Renaming must not force replacement: a
// replaced section loses its place and takes its rules with it.
func configUpdated(name string) string {
	return providerBlock + fmt.Sprintf(`
resource "pb_access_and_data_section" "test" {
  name = "%[1]s-updated"
}
`, name)
}

// rule is one inline rule: tf_name and position are Terraform's, name is what the API and the UI show.
type rule struct {
	tfName   string
	position int
	action   string
	// title is the rule's name for the API, when it must be something other than the default.
	title string
}

func (r rule) hcl(section string) string {
	action := r.action
	if action == "" {
		action = "allow"
	}
	title := r.title
	if title == "" {
		title = section + "-" + r.tfName
	}
	return fmt.Sprintf(`{
      tf_name  = %[1]q
      position = %[2]d
      name     = %[3]q
      mode     = "active"
      applications = {
        saas = {
          access_mode = "specific"
          specific    = { urls = ["*://example.com/*"] }
        }
        private            = { access_mode = "none" }
        non_web            = { access_mode = "none" }
        local_desktop      = { access_mode = "none" }
        application_groups = { access_mode = "none" }
      }
      access   = { action = %[4]q }
      tracking = { log_level = "off" }
    }`, r.tfName, r.position, title, action)
}

func configRules(name string, rules ...rule) string {
	hcl := ""
	for _, r := range rules {
		hcl += "    " + r.hcl(name) + ",\n"
	}
	return providerBlock + fmt.Sprintf(`
resource "pb_access_and_data_section" "test" {
  name  = %[1]q
  rules = [
%[2]s  ]
}
`, name, hcl)
}

// liveRuleOrder is the names of the rules the section holds, in the order the API has them, read
// through the API and not through Terraform.
func liveRuleOrder(t *testing.T, id string) ([]string, error) {
	t.Helper()
	tree, err := shared.ReadLiveTree(context.Background(), shared.NewPolicyAPI(acctest.APIClient(t), shared.AccessAndDataPath))
	if err != nil {
		return nil, err
	}
	section := tree.Section(id)
	if section == nil {
		return nil, fmt.Errorf("section %s is not in the policy", id)
	}
	var names []string
	for _, r := range section.Rules {
		names = append(names, r.Name)
	}
	return names, nil
}

// checkOrder asserts the live order of the rules of the section at address.
func checkOrder(t *testing.T, name string, tfNames ...string) resource.TestCheckFunc {
	return checkOrderAt(t, address, name, tfNames...)
}

func checkOrderAt(t *testing.T, at, name string, tfNames ...string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[at]
		if !ok {
			return fmt.Errorf("%s not found in state", at)
		}
		got, err := liveRuleOrder(t, rs.Primary.Attributes["id"])
		if err != nil {
			return err
		}
		var want []string
		for _, n := range tfNames {
			want = append(want, name+"-"+n)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			return fmt.Errorf("the section holds %v, want %v", got, want)
		}
		return nil
	}
}

// Rules walks what a section with rules has to get right: the rules are created and put in order in the
// same apply, a reorder is one change and not a recreation, renumbering changes nothing in the API, and
// a rule removed from the configuration is deleted. Every step ends in an empty plan after a refresh.
func TestAccAccessAndDataSection_rules(t *testing.T) {
	name := acctest.RandName()
	emptyAfter := resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
	placement := func(rule, attribute string) statecheck.StateCheck {
		return statecheck.ExpectKnownValue(address, tfjsonpath.New("placements").AtMapKey(rule).AtMapKey(attribute), knownvalue.NotNull())
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRules(name, rule{tfName: "first", position: 10}, rule{tfName: "second", position: 20}),
				ConfigStateChecks: []statecheck.StateCheck{
					placement("first", "item_id"), placement("second", "item_id"),
					statecheck.ExpectKnownValue(address, tfjsonpath.New("placements").AtMapKey("second").AtMapKey("position"), knownvalue.Int64Exact(20)),
				},
				Check:            checkOrder(t, name, "first", "second"),
				ConfigPlanChecks: emptyAfter,
			},
			{
				// Swap by writing them in the other order.
				Config: configRules(name, rule{tfName: "second", position: 10}, rule{tfName: "first", position: 20}),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: checkOrder(t, name, "second", "first"),
			},
			{
				// Renumbering keeps the order.
				Config:           configRules(name, rule{tfName: "second", position: 100}, rule{tfName: "first", position: 200}),
				Check:            checkOrder(t, name, "second", "first"),
				ConfigPlanChecks: emptyAfter,
			},
			{
				// Edit one rule's content, add one in the middle, drop one.
				Config:           configRules(name, rule{tfName: "second", position: 100, action: "block"}, rule{tfName: "third", position: 150}),
				Check:            checkOrder(t, name, "second", "third"),
				ConfigPlanChecks: emptyAfter,
			},
		},
	})
}

// sectionOf renders one section resource with its rules, named after its label.
func sectionOf(label, title string, rules ...rule) string {
	hcl := ""
	for _, r := range rules {
		hcl += "    " + r.hcl(title) + ",\n"
	}
	return fmt.Sprintf(`
resource "pb_access_and_data_section" %[1]q {
  name  = %[2]q
  rules = [
%[3]s  ]
}
`, label, title, hcl)
}

// A rule moved by someone in the UI shows as a change of its position, and the next apply puts it back.
func TestAccAccessAndDataSection_orderDrift(t *testing.T) {
	name := acctest.RandName()
	config := configRules(name, rule{tfName: "first", position: 10}, rule{tfName: "second", position: 20})
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: config, Check: captureID(&id)},
			{
				PreConfig: func() {
					ctx := context.Background()
					c := acctest.APIClient(t)
					tree, err := shared.ReadLiveTree(ctx, shared.NewPolicyAPI(c, shared.AccessAndDataPath))
					if err != nil || tree.Section(id) == nil || len(tree.Section(id).Rules) != 2 {
						t.Fatalf("reading the section before moving its rules: %v", err)
					}
					rules := tree.Section(id).Rules
					if err := shared.NewPolicyAPI(c, shared.AccessAndDataPath).PutSectionOrder(ctx, id, []string{rules[1].ID, rules[0].ID}); err != nil {
						t.Fatalf("moving a rule out of band: %v", err)
					}
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: checkOrder(t, name, "first", "second"),
			},
		},
	})
}

// A rule made in the section outside Terraform is unlisted: the plan warns and the next apply deletes it.
func TestAccAccessAndDataSection_unlisted(t *testing.T) {
	name := acctest.RandName()
	config := configRules(name, rule{tfName: "first", position: 10})
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: config, Check: captureID(&id)},
			{
				PreConfig: func() {
					body := ruleJSON(name+"-made-in-the-ui", "allow")
					body["positioning"] = map[string]any{"target": map[string]any{"position": "bottom", "sectionId": id}}
					if _, err := acctest.APIClient(t).Do(context.Background(), "POST", shared.AccessAndDataPath+"/rules", body); err != nil {
						t.Fatalf("making a rule in the section out of band: %v", err)
					}
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: checkOrder(t, name, "first"),
			},
		},
	})
}

// Two section resources apply at once, as Terraform does, and write to the one policy. Moving a rule from
// one to the other recreates it, since each section knows only its own rules.
func TestAccAccessAndDataSection_twoSections(t *testing.T) {
	name := acctest.RandName()
	one, two := name+"-one", name+"-two"
	configs := func(first, second []rule) string {
		return providerBlock + sectionOf("one", one, first...) + sectionOf("two", two, second...)
	}
	addrOne, addrTwo := "pb_access_and_data_section.one", "pb_access_and_data_section.two"

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configs([]rule{{tfName: "a", position: 10}, {tfName: "b", position: 20}}, []rule{{tfName: "c", position: 10}, {tfName: "d", position: 20}}),
				Check: resource.ComposeTestCheckFunc(
					checkOrderAt(t, addrOne, one, "a", "b"),
					checkOrderAt(t, addrTwo, two, "c", "d"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
			{
				Config: configs([]rule{{tfName: "a", position: 10}}, []rule{{tfName: "c", position: 10}, {tfName: "b", position: 15}, {tfName: "d", position: 20}}),
				Check: resource.ComposeTestCheckFunc(
					checkOrderAt(t, addrOne, one, "a"),
					checkOrderAt(t, addrTwo, two, "c", "b", "d"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
			},
		},
	})
}

// An import places every rule the section holds, keyed by its name. A configuration takes them over when
// each rule's tf_name is that name, and then the imported state is the applied one.
func TestAccAccessAndDataSection_importAdoptsRules(t *testing.T) {
	name := acctest.RandName()
	first, second := name+"-first", name+"-second"

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: configRules(name, rule{tfName: first, title: first, position: 10}, rule{tfName: second, title: second, position: 20})},
			{
				ResourceName:      address,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// ruleJSON is a minimal valid rule as the API takes it, for the tests that make or change a rule behind
// Terraform's back.
func ruleJSON(title, action string) map[string]any {
	return map[string]any{
		"name": title, "mode": "active",
		"applications": map[string]any{
			"saas":              map[string]any{"accessMode": "specific", "specific": map[string]any{"urls": []map[string]any{{"url": "*://example.com/*", "strict_mode": true}}}},
			"private":           map[string]any{"accessMode": "none"},
			"nonWeb":            map[string]any{"accessMode": "none"},
			"localDesktop":      map[string]any{"accessMode": "none"},
			"applicationGroups": map[string]any{"accessMode": "none"},
		},
		"access":   map[string]any{"action": action},
		"tracking": map[string]any{"logLevel": "off"},
	}
}

// liveRuleID is the id of the rule with the title in the section, read through the API.
func liveRuleID(t *testing.T, sectionID, title string) string {
	t.Helper()
	tree, err := shared.ReadLiveTree(context.Background(), shared.NewPolicyAPI(acctest.APIClient(t), shared.AccessAndDataPath))
	if err != nil || tree.Section(sectionID) == nil {
		t.Fatalf("reading the section %s: %v", sectionID, err)
	}
	for _, r := range tree.Section(sectionID).Rules {
		if r.Name == title {
			return r.ID
		}
	}
	t.Fatalf("no rule %q in the section %s", title, sectionID)
	return ""
}

// A rule deleted outside Terraform is created again, in its place.
func TestAccAccessAndDataSection_ruleDisappears(t *testing.T) {
	name := acctest.RandName()
	config := configRules(name, rule{tfName: "first", position: 10}, rule{tfName: "second", position: 20})
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: config, Check: captureID(&id)},
			{
				PreConfig: func() {
					rules := "/rules/" + liveRuleID(t, id, name+"-first")
					if _, err := acctest.APIClient(t).Do(context.Background(), "DELETE", shared.AccessAndDataPath+rules, nil); err != nil {
						t.Fatalf("deleting a rule out of band: %v", err)
					}
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
				Check: checkOrder(t, name, "first", "second"),
			},
		},
	})
}

// A rule changed outside Terraform shows as a change of its content, and the next apply puts it back.
func TestAccAccessAndDataSection_ruleDrift(t *testing.T) {
	name := acctest.RandName()
	config := configRules(name, rule{tfName: "first", position: 10})
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: config, Check: captureID(&id)},
			{
				PreConfig: func() {
					title := name + "-first"
					path := shared.AccessAndDataPath + "/rules/" + liveRuleID(t, id, title)
					if _, err := acctest.APIClient(t).Do(context.Background(), "PUT", path, ruleJSON(title, "block")); err != nil {
						t.Fatalf("changing a rule out of band: %v", err)
					}
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(address,
							tfjsonpath.New("placements").AtMapKey("first").AtMapKey("content").AtMapKey("access").AtMapKey("action"), knownvalue.StringExact("allow")),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}
