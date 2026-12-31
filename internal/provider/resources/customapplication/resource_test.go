// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry. Keeping them here
// rather than in package customapplication is what avoids an import cycle.
//
// The four standard tests — CRUD, import, drift, disappears — are not a generic
// checklist. Each is a bug this provider has shipped; the comment on each says
// which. The three after them cover what is specific to this resource: clearing
// optional attributes, an empty description, and a category that cannot be
// removed.
//
// They use resource.Test, so the cases run one after another. Custom
// applications have no ordering or section constraints, but they share the
// tenant's url quota; serial runs keep a failure easy to attribute.
package customapplication_test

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
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/customapplication"
)

const (
	address  = "prismabrowser_custom_application.test"
	typeName = "prismabrowser_custom_application"
)

// Every url here is already in the server's stored form (lowercase scheme and
// host, no www. host, no query string), so it reads back unchanged. See the
// package README for the urls the server rewrites.
const (
	urlA = "*://example.com/*"
	urlB = "https://b.test/path/*"
	urlC = "*://*.example.org/*"
)

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges.
// Delete and the read after it are the framework's teardown and checkDestroy,
// which asks the API directly whether the object survived.
func TestAccCustomApplication_CRUD(t *testing.T) {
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
					check("description", knownvalue.StringExact("first")),
					check("classification", knownvalue.StringExact("Sanctioned")),
					check("category", knownvalue.StringExact("Analytics")),
					check("urls", knownvalue.ListExact([]knownvalue.Check{
						knownvalue.StringExact(urlA),
						knownvalue.StringExact(urlB),
					})),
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
					check("description", knownvalue.StringExact("second")),
					check("classification", knownvalue.StringExact("Tolerated")),
					check("category", knownvalue.StringExact("Email")),
					check("urls", knownvalue.ListExact([]knownvalue.Check{
						knownvalue.StringExact(urlC),
					})),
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
// prior state, so it must be declared rather than quietly diverging (#7). Every
// attribute here is read back, so ImportIgnores is empty and this verifies all
// of them.
func TestAccCustomApplication_import(t *testing.T) {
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
				ImportStateVerifyIgnore: customapplication.ImportIgnores(),
			},
		},
	})
}

// Drift mutates the object out of band; the next plan must propose putting it
// back. A Read that folds the response into prior state too generously reports
// no drift at all (#4). The assertion is ExpectResourceAction(Update) rather
// than a non-empty plan: if Read missed the change the plan is empty, and this
// says so.
func TestAccCustomApplication_drift(t *testing.T) {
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
				// The apply put the description back.
				ConfigStateChecks: []statecheck.StateCheck{
					check("description", knownvalue.StringExact("first")),
				},
			},
		},
	})
}

// Disappears deletes the object out of band; the next plan must propose
// recreating it rather than erroring.
func TestAccCustomApplication_disappears(t *testing.T) {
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

// Minimal covers what an unconfigured attribute turns into, and clearing.
//
//   - Created with only name and urls: description takes its Default "",
//     classification takes its Default "Unclassified", and category reads back
//     null. The refresh plan must be empty, which proves none of the three goes
//     unknown or flaps.
//   - Then every optional attribute set, then description and classification
//     removed again. PATCH keeps an omitted field, so this only works because
//     the Defaults send "" and "Unclassified"; the state checks prove the
//     server actually cleared both.
func TestAccCustomApplication_minimal(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configMinimal(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("description", knownvalue.StringExact("")),
					check("classification", knownvalue.StringExact("Unclassified")),
					check("category", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configBasic(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
				},
			},
			// Remove description and classification; category is removed in _category.
			{
				Config: configCategoryOnly(name, "Analytics"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("description", knownvalue.StringExact("")),
					check("classification", knownvalue.StringExact("Unclassified")),
					check("category", knownvalue.StringExact("Analytics")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Empty description: `description = ""` and an omitted description are the same
// value. Both plan "", are sent as "", and read back "", so neither may fail
// with "Provider produced inconsistent result after apply" (the review thread on
// the validator: state folded the API's "" to null, contradicting a configured
// ""), and switching between them is not a change.
//
//   - Created with `description = ""`: state is "" and the refresh plan is empty.
//   - Set to text, then back to "": the PATCH really clears it.
//   - Then removed from the configuration: the plan is empty, because omitted
//     and "" are one value.
//   - Import reads the same "" back, so nothing needs ignoring.
func TestAccCustomApplication_emptyDescription(t *testing.T) {
	name := acctest.RandName()
	empty := []statecheck.StateCheck{check("description", knownvalue.StringExact(""))}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config:            configDescription(name, ""),
				ConfigStateChecks: empty,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config:            configDescription(name, "some text"),
				ConfigStateChecks: []statecheck.StateCheck{check("description", knownvalue.StringExact("some text"))},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config:            configDescription(name, ""),
				ConfigStateChecks: empty,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// Omitted is the same value as "": nothing to change.
			{
				Config:            configMinimal(name),
				ConfigStateChecks: empty,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: customapplication.ImportIgnores(),
			},
		},
	})
}

// Removing category sends null, which clears it. A category written in another
// case must apply cleanly: the API stores the catalog's spelling, and state
// keeps the configured one.
func TestAccCustomApplication_category(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configCategoryOnly(name, "analytics"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("category", knownvalue.StringExact("analytics")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configMinimal(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("category", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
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
	_, err := customapplication.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return customapplication.NewAPI(c).Delete(ctx, id)
}

// drift changes the description behind Terraform's back so the next plan has
// something to correct. Update is a PATCH, so only type and the changed field
// are sent; everything else keeps its stored value.
func drift(ctx context.Context, c *client.Client, id string) error {
	changed := "changed out of band"
	return customapplication.NewAPI(c).Update(ctx, id, customapplication.PatchBody{
		Type:        "custom",
		Description: &changed,
	})
}

// configBasic sets every attribute. Analytics and Email are categories from the
// tenant's catalog (GET /v1/applications/categories).
func configBasic(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_custom_application" "test" {
  name           = %[1]q
  description    = "first"
  classification = "Sanctioned"
  category       = "Analytics"
  urls           = [%[2]q, %[3]q]
}
`, name, urlA, urlB)
}

// configUpdated changes every mutable attribute of configBasic in place. None
// of them forces replacement.
func configUpdated(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_custom_application" "test" {
  name           = "%[1]s-updated"
  description    = "second"
  classification = "Tolerated"
  category       = "Email"
  urls           = [%[2]q]
}
`, name, urlC)
}

// configMinimal sets only the required attributes.
func configMinimal(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_custom_application" "test" {
  name = %[1]q
  urls = [%[2]q]
}
`, name, urlA)
}

// configDescription is configMinimal plus a description.
func configDescription(name, description string) string {
	return fmt.Sprintf(`
resource "prismabrowser_custom_application" "test" {
  name        = %[1]q
  description = %[2]q
  urls        = [%[3]q]
}
`, name, description, urlA)
}

// configCategoryOnly is configMinimal plus a category.
func configCategoryOnly(name, category string) string {
	return fmt.Sprintf(`
resource "prismabrowser_custom_application" "test" {
  name     = %[1]q
  category = %[2]q
  urls     = [%[3]q]
}
`, name, category, urlA)
}
