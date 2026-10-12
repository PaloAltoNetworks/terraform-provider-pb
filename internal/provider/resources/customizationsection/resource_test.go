// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry. Keeping them here
// rather than in package customizationsection is what avoids an import cycle.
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
package customizationsection_test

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
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/customizationsection"
)

const (
	address  = "pb_customization_section.test"
	typeName = "pb_customization_section"
)

// todo fails every test until this file is filled in. A scaffold that passes CI
// while empty is how a half-finished resource gets merged. Work through the
// TODOs, then delete this function and its four calls.
func todo(t *testing.T) {
	t.Helper()
	t.Fatal("TODO: fill in the configurations and checks in this file, then delete todo()")
}

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges
// (the plan settles only via the plan modifier). Delete and the read after it
// are the framework's teardown
// and checkDestroy, which asks the API directly whether the object survived.
func TestAccCustomizationSection_CRUD(t *testing.T) {
	todo(t)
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
					// TODO: every attribute configBasic sets, plus the
					// server-assigned ones worth pinning.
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
				Config:            configUpdated(name),
				ConfigStateChecks: []statecheck.StateCheck{
					// TODO: the changed values.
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
func TestAccCustomizationSection_import(t *testing.T) {
	todo(t)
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
				ImportStateVerifyIgnore: customizationsection.ImportIgnores(),
			},
		},
	})
}

// Drift mutates the object out of band; the next plan must propose putting it
// back. A Read that folds the response into prior state too generously reports
// no drift at all (#4). The assertion is ExpectResourceAction(Update) rather
// than a non-empty plan: if Read missed the change the plan is empty, and this
// says so.
func TestAccCustomizationSection_drift(t *testing.T) {
	todo(t)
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
func TestAccCustomizationSection_disappears(t *testing.T) {
	todo(t)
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
	_, err := customizationsection.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return customizationsection.NewAPI(c).Delete(ctx, id)
}

// drift changes the object behind Terraform's back so the next plan has
// something to correct. PUT is a full replacement, so resend the whole body with
// one field altered.
func drift(ctx context.Context, c *client.Client, id string) error {
	api := customizationsection.NewAPI(c)
	got, err := api.Read(ctx, id)
	if err != nil {
		return fmt.Errorf("reading before drift: %w", err)
	}
	// TODO: alter something the configuration pins, so the plan must put it back.
	return api.Update(ctx, id, customizationsection.Body{Name: got.Name})
}

func configBasic(name string) string {
	return fmt.Sprintf(`
resource "pb_customization_section" "test" {
  name = %[1]q
  # TODO: every optional attribute these tests exercise, set to a value.
}
`, name)
}

// configUpdated changes every mutable attribute of configBasic in place. It must
// not change anything that forces replacement.
func configUpdated(name string) string {
	return fmt.Sprintf(`
resource "pb_customization_section" "test" {
  name = %[1]q
  # TODO: changed values.
}
`, name)
}
