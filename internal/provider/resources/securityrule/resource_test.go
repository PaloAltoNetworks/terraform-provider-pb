// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry. Keeping them here
// rather than in package securityrule is what avoids an import cycle.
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
package securityrule_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/securityrule"
)

const (
	address  = "prismabrowser_security_rule.test"
	typeName = "prismabrowser_security_rule"
)

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges
// (the plan settles only via the plan modifier). Delete and the read after it
// are the framework's teardown
// and checkDestroy, which asks the API directly whether the object survived.
func TestAccSecurityRule_CRUD(t *testing.T) {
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
					check("mode", knownvalue.StringExact("disabled")),
					check("description", knownvalue.StringExact("managed by the acceptance suite")),
					check("controls.cast.action", knownvalue.StringExact("block")),
					check("controls.browser_lock.idle_timeout_minutes", knownvalue.Int64Exact(15)),
					// Filled in by the API, never sent. If this is null the
					// response was not folded into state.
					check("controls.session_refresh.max_session_duration", knownvalue.NotNull()),
					// Not configured, and the API does not return them.
					check("controls.popups", knownvalue.Null()),
					check("scope", knownvalue.NotNull()),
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
					check("mode", knownvalue.StringExact("active")),
					check("description", knownvalue.StringExact("updated by the acceptance suite")),
					check("controls.cast.action", knownvalue.StringExact("allow")),
					check("controls.browser_lock.idle_timeout_minutes", knownvalue.Int64Exact(30)),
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
func TestAccSecurityRule_import(t *testing.T) {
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
				ImportStateVerifyIgnore: securityrule.ImportIgnores(),
			},
		},
	})
}

// Drift mutates the object out of band; the next plan must propose putting it
// back. A Read that folds the response into prior state too generously reports
// no drift at all (#4). The assertion is ExpectResourceAction(Update) rather
// than a non-empty plan: if Read missed the change the plan is empty, and this
// says so.
func TestAccSecurityRule_drift(t *testing.T) {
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
func TestAccSecurityRule_disappears(t *testing.T) {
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

// allow_save_as_pdf has a spec default of true that the API honours only under
// action=allowSpecific. The schema carries no default, so the dry run plans what
// the server stores under allowAny: nothing.
func TestAccSecurityRule_allowAnyPrinters(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{{
			Config: configAllowAnyPrinters(name),
			ConfigStateChecks: []statecheck.StateCheck{
				check("controls.allowed_printers.action", knownvalue.StringExact("allowAny")),
				check("controls.allowed_printers.allow_save_as_pdf", knownvalue.Null()),
			},
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}

// Under byDeviceType, an unset per-type limit means no limit for that device type. The provider
// must send it as an explicit null, read the null back, and import the rule (TW-58488).
func TestAccSecurityRule_unlimitedDeviceType(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configDeviceLimits(name, "max_desktop_devices = 2"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.concurrent_number_of_devices.max_desktop_devices", knownvalue.Int64Exact(2)),
					check("controls.concurrent_number_of_devices.max_mobile_devices", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: securityrule.ImportIgnores(),
			},
			{
				Config: configDeviceLimits(name, "max_desktop_devices = 2\n      max_mobile_devices  = 1"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.concurrent_number_of_devices.max_mobile_devices", knownvalue.Int64Exact(1)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// Removing the limit must reach the server. With the attribute
			// Computed, this planned no change and the old limit stayed.
			{
				Config: configDeviceLimits(name, "max_desktop_devices = 2"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.concurrent_number_of_devices.max_mobile_devices", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// The mirror of TestAccSecurityRule_unlimitedDeviceType: desktops unlimited,
// then limited, then unlimited again.
func TestAccSecurityRule_unlimitedDesktopDeviceType(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configDeviceLimits(name, "max_mobile_devices = 2"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.concurrent_number_of_devices.max_desktop_devices", knownvalue.Null()),
					check("controls.concurrent_number_of_devices.max_mobile_devices", knownvalue.Int64Exact(2)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configDeviceLimits(name, "max_desktop_devices = 1\n      max_mobile_devices  = 2"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.concurrent_number_of_devices.max_desktop_devices", knownvalue.Int64Exact(1)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configDeviceLimits(name, "max_mobile_devices = 2"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.concurrent_number_of_devices.max_desktop_devices", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Dotted paths, so a nested control reads as one string. tfjsonpath.New takes
// a single key, not a path.
func check(attribute string, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(address, jsonPath(attribute), want)
}

func jsonPath(attribute string) tfjsonpath.Path {
	parts := strings.Split(attribute, ".")
	path := tfjsonpath.New(parts[0])
	for _, part := range parts[1:] {
		path = path.AtMapKey(part)
	}
	return path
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
	_, err := securityrule.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return securityrule.NewAPI(c).Delete(ctx, id)
}

// drift changes the object behind Terraform's back so the next plan has
// something to correct. PUT is a full replacement, so resend the whole body with
// one field altered.
func drift(ctx context.Context, c *client.Client, id string) error {
	api := securityrule.NewAPI(c)
	got, err := api.Read(ctx, id)
	if err != nil {
		return fmt.Errorf("reading before drift: %w", err)
	}
	// Flip a control the configuration pins. PUT is a full replacement, so the
	// rest of the body has to go back as it was.
	got.Controls.Cast.Action = "allow"
	_, err = api.Update(ctx, id, securityrule.Body{
		Name:        got.Name,
		Mode:        got.Mode,
		Description: got.Description,
		Controls:    got.Controls,
	})
	return err
}

func configBasic(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_security_rule" "test" {
  name        = %[1]q
  mode        = "disabled"
  description = "managed by the acceptance suite"

  scope = {
    users = { is_any = true }
  }

  controls = {
    cast        = { action = "block" }
    browser_lock = {
      action               = "enable"
      idle_timeout_minutes = 15
    }
    session_refresh = { action = "enable" }
  }
}
`, name)
}

// configUpdated changes every mutable attribute of configBasic in place. It must
// not change anything that forces replacement.
func configUpdated(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_security_rule" "test" {
  name        = %[1]q
  mode        = "active"
  description = "updated by the acceptance suite"

  scope = {
    users = { is_any = true }
  }

  controls = {
    cast        = { action = "allow" }
    browser_lock = {
      action               = "enable"
      idle_timeout_minutes = 30
    }
    session_refresh = { action = "enable" }
  }
}
`, name)
}

// limits is the per-type limit lines; a limit left out means no limit.
func configDeviceLimits(name, limits string) string {
	return fmt.Sprintf(`
resource "prismabrowser_security_rule" "test" {
  name = %[1]q
  mode = "disabled"

  controls = {
    concurrent_number_of_devices = {
      action     = "limited"
      limit_mode = "byDeviceType"
      %[2]s
    }
  }
}
`, name, limits)
}

func configAllowAnyPrinters(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_security_rule" "test" {
  name = %[1]q
  mode = "disabled"

  controls = {
    allowed_printers = { action = "allowAny" }
  }
}
`, name)
}

func TestAccSecurityRule_hardwareBackedKeysProtection(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configControls(name, `
    hardware_backed_keys_protection = { action = "enable" }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.hardware_backed_keys_protection.action", knownvalue.StringExact("enable")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configControls(name, `
    hardware_backed_keys_protection = { action = "disable" }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.hardware_backed_keys_protection.action", knownvalue.StringExact("disable")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "prismabrowser_security_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// block_bypass set, then left out.
func TestAccSecurityRule_forceHttps(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configControls(name, `
    force_https = { action = "enable", block_bypass = true }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.force_https.block_bypass", knownvalue.Bool(true)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configControls(name, `
    force_https = { action = "enable" }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "prismabrowser_security_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccSecurityRule_sessionRefresh(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configControls(name, `
    session_refresh = { action = "enable", inactivity_timeout = "15min" }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.session_refresh.inactivity_timeout", knownvalue.StringExact("15min")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configControls(name, `
    session_refresh = { action = "enable", inactivity_timeout = "1hour" }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.session_refresh.inactivity_timeout", knownvalue.StringExact("1hour")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "prismabrowser_security_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func configControls(name, controls string) string {
	return fmt.Sprintf(`
resource "prismabrowser_security_rule" "test" {
  name = %[1]q
  mode = "disabled"

  controls = {%[2]s  }
}
`, name, controls)
}
