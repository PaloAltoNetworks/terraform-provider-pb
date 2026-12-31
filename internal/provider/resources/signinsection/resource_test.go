// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry. Keeping them here
// rather than in package signinsection is what avoids an import cycle.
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
package signinsection_test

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

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/signinsection"
)

const (
	address  = "prismabrowser_sign_in_section.test"
	typeName = "prismabrowser_sign_in_section"
)

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges
// (the plan settles only via the plan modifier). Delete and the read after it
// are the framework's teardown
// and checkDestroy, which asks the API directly whether the object survived.
func TestAccSignInSection_CRUD(t *testing.T) {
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
func TestAccSignInSection_import(t *testing.T) {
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
				ImportStateVerifyIgnore: signinsection.ImportIgnores(),
			},
		},
	})
}

// Drift mutates the object out of band; the next plan must propose putting it
// back. A Read that folds the response into prior state too generously reports
// no drift at all (#4). The assertion is ExpectResourceAction(Update) rather
// than a non-empty plan: if Read missed the change the plan is empty, and this
// says so.
func TestAccSignInSection_drift(t *testing.T) {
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
func TestAccSignInSection_disappears(t *testing.T) {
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
	_, err := signinsection.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return signinsection.NewAPI(c).Delete(ctx, id)
}

// Renames the section behind Terraform's back so the next plan has something to
// correct.
func drift(ctx context.Context, c *client.Client, id string) error {
	api := signinsection.NewAPI(c)
	if _, err := api.Read(ctx, id); err != nil {
		return fmt.Errorf("reading before drift: %w", err)
	}
	return api.Update(ctx, id, signinsection.Body{Name: "renamed out of band"})
}

func configBasic(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_sign_in_section" "test" {
  name  = %[1]q
  items = []
}
`, name)
}

// name is the only mutable attribute. Renaming must not force replacement: a
// replaced section loses its place and takes its rules with it.
func configUpdated(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_sign_in_section" "test" {
  name  = "%[1]s-updated"
  items = []
}
`, name)
}

// items orders the section's rules, pulls them in from the top level, and
// deletes a rule added to the section outside Terraform.
func TestAccSignInSection_items(t *testing.T) {
	name := acctest.RandName()
	var id, oob string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configItems(name, `
    { id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
    { id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
`),
				Check: checkSectionOrder(t, "prismabrowser_sign_in_rule.a", "prismabrowser_sign_in_rule.b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configItems(name, `
    { id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
    { id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkSectionOrder(t, "prismabrowser_sign_in_rule.b", "prismabrowser_sign_in_rule.a"),
					captureID(&id),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				PreConfig: func() {
					var err error
					oob, err = createRuleInSection(context.Background(), acctest.APIClient(t), id, name+"-oob")
					if err != nil {
						t.Fatalf("adding an out-of-band rule to the section: %v", err)
					}
				},
				Config: configItems(name, `
    { id = prismabrowser_sign_in_rule.b.id, name = prismabrowser_sign_in_rule.b.name },
    { id = prismabrowser_sign_in_rule.a.id, name = prismabrowser_sign_in_rule.a.name },
`),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkSectionOrder(t, "prismabrowser_sign_in_rule.b", "prismabrowser_sign_in_rule.a"),
					func(*terraform.State) error {
						_, err := acctest.APIClient(t).Do(context.Background(), "GET", "/v1/policy/sign-in/rules/"+oob, nil)
						if !errors.Is(err, client.ErrNotFound) {
							return fmt.Errorf("out-of-band rule %s survived the apply (err=%v)", oob, err)
						}
						return nil
					},
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Rules chained with depends_on: the API fails some concurrent rule creates.
func configItems(name, items string) string {
	return fmt.Sprintf(`
resource "prismabrowser_sign_in_rule" "a" {
  name   = "%[1]s-a"
  mode   = "active"
  action = "allow"
  scope  = { users = { is_any = true } }
}

resource "prismabrowser_sign_in_rule" "b" {
  name       = "%[1]s-b"
  mode       = "active"
  action     = "allow"
  scope      = { users = { is_any = true } }
  depends_on = [prismabrowser_sign_in_rule.a]
}

resource "prismabrowser_sign_in_section" "test" {
  name  = %[1]q
  items = [%[2]s  ]
}
`, name, items)
}

func checkSectionOrder(t *testing.T, rules ...string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		sectionId := s.RootModule().Resources[address].Primary.ID
		live, err := signinsection.NewAPI(acctest.APIClient(t)).RulesInSection(context.Background(), sectionId)
		if err != nil {
			return err
		}
		var got []string
		for _, l := range live {
			got = append(got, l.Id)
		}
		var want []string
		for _, r := range rules {
			want = append(want, s.RootModule().Resources[r].Primary.ID)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			return fmt.Errorf("section holds %v, want %v (%v)", got, want, rules)
		}
		return nil
	}
}

// Creates a rule at the top level, then moves it to the end of the section with the section PUT.
func createRuleInSection(ctx context.Context, c *client.Client, sectionId, name string) (string, error) {
	raw, err := c.Do(ctx, "POST", "/v1/policy/sign-in/rules", map[string]any{
		"name":   name,
		"mode":   "active",
		"action": "allow",
		"scope":  map[string]any{"users": map[string]any{"isAny": true}},
	})
	if err != nil {
		return "", err
	}
	var created client.IDResponse
	if err := client.Decode(raw, &created); err != nil {
		return "", err
	}

	api := signinsection.NewAPI(c)
	live, err := api.RulesInSection(ctx, sectionId)
	if err != nil {
		return created.Id, err
	}
	body := signinsection.PositionsBody{Positions: []string{}}
	for _, l := range live {
		body.Positions = append(body.Positions, l.Id)
	}
	body.Positions = append(body.Positions, created.Id)
	return created.Id, api.PutPositions(ctx, sectionId, body)
}
