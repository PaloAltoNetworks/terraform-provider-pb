// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

const securityRuleResourceName = "pb_security_rule.test"

// These use resource.Test rather than resource.ParallelTest, deliberately.
// Creating policy rules concurrently in one tenant makes the API fail with
// INTERNAL_ERROR ("Failed to create ..."): the writes contend server-side. Run in
// parallel, roughly one in three creates fails; run serially, they are stable.

func TestAccSecurityRule_basic(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSecurityRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSecurityRuleConfig_basic(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("mode"), knownvalue.StringExact("active")),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("id"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("browser_history").AtMapKey("action"),
						knownvalue.StringExact("disable")),
					// A control the config never mentions must be null, not unknown.
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("web_usb_api"), knownvalue.Null()),
				},
			},
			{
				ResourceName:      securityRuleResourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccSecurityRule_controls exercises the translation in both directions: a
// control is added, one is removed, and a scalar inside a control changes.
func TestAccSecurityRule_controls(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSecurityRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSecurityRuleConfig_controls(rName, 15, false),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("browser_lock").AtMapKey("idle_timeout_minutes"),
						knownvalue.Int64Exact(15)),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("web_usb_api"), knownvalue.Null()),
					// A list inside a control must survive the round trip.
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("popups").AtMapKey("excluded_domains"),
						knownvalue.ListExact([]knownvalue.Check{
							knownvalue.StringExact("example.com"),
						})),
				},
			},
			{
				Config: testAccSecurityRuleConfig_controls(rName, 30, true),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("browser_lock").AtMapKey("idle_timeout_minutes"),
						knownvalue.Int64Exact(30)),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("web_usb_api").AtMapKey("action"),
						knownvalue.StringExact("block")),
				},
			},
			{
				// Back to the first shape: web_usb_api must return to null rather
				// than lingering in state.
				Config: testAccSecurityRuleConfig_controls(rName, 30, false),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("web_usb_api"), knownvalue.Null()),
				},
			},
		},
	})
}

func TestAccSecurityRule_disappears(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSecurityRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config:             testAccSecurityRuleConfig_basic(rName),
				Check:              testAccCheckSecurityRuleDisappears(t, securityRuleResourceName),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func testAccSecurityRuleConfig_basic(rName string) string {
	return fmt.Sprintf(`
resource "pb_security_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = {
    users = { is_any = true }
  }

  controls = {
    browser_history = { action = "disable" }
  }
}
`, rName)
}

func testAccSecurityRuleConfig_controls(rName string, idleTimeout int, withUsb bool) string {
	usb := ""
	if withUsb {
		usb = `    web_usb_api = { action = "block" }`
	}
	return fmt.Sprintf(`
resource "pb_security_rule" "test" {
  name        = %[1]q
  mode        = "active"
  description = "controls round-trip"

  scope = {
    users = { is_any = true }
  }

  controls = {
    browser_history = { action = "disable" }
    popups = {
      action           = "block"
      excluded_domains = ["example.com"]
    }
    browser_lock = {
      action               = "enable"
      idle_timeout_minutes = %[2]d
    }
%[3]s
  }
}
`, rName, idleTimeout, usb)
}

func testAccCheckSecurityRuleDisappears(t *testing.T, name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not found in state", name)
		}
		id := rs.Primary.Attributes["id"]
		c := securityRuleClient{http: testAccClient(t)}
		if err := c.DeleteSecurityRule(context.Background(), id); err != nil {
			return fmt.Errorf("deleting security rule (%s) out of band: %w", id, err)
		}
		return nil
	}
}

func testAccCheckSecurityRuleDestroy(s *terraform.State) error {
	var c *securityRuleClient
	ctx := context.Background()

	for _, rs := range s.RootModule().Resources {
		if rs.Type != "pb_security_rule" {
			continue
		}
		if c == nil {
			raw, err := testAccDestroyClient()
			if err != nil {
				return err
			}
			c = &securityRuleClient{http: raw}
		}
		id := rs.Primary.Attributes["id"]
		_, err := c.GetSecurityRule(ctx, id)
		if errors.Is(err, client.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking security rule (%s) was destroyed: %w", id, err)
		}
		return fmt.Errorf("security rule (%s) still exists", id)
	}
	return nil
}

// TestAccSecurityRule_attributes covers the top-level attributes the other tests
// only set at create: changing mode, and setting, changing and then *removing*
// description. Removal is the interesting case — the API returns an unset
// description as "" rather than omitting it, so stateFromAPI normalises it back to
// null; without that, an unconfigured description would diff on every plan.
func TestAccSecurityRule_attributes(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSecurityRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSecurityRuleConfig_attributes(rName, "active", `description = "first"`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("description"), knownvalue.StringExact("first")),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("mode"), knownvalue.StringExact("active")),
				},
			},
			{
				Config: testAccSecurityRuleConfig_attributes(rName, "disabled", `description = "second"`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("description"), knownvalue.StringExact("second")),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("mode"), knownvalue.StringExact("disabled")),
				},
			},
			{
				// description removed entirely.
				Config: testAccSecurityRuleConfig_attributes(rName, "disabled", ""),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("description"), knownvalue.Null()),
				},
			},
		},
	})
}

// TestAccSecurityRule_scope exercises all five scope dimensions with real lists,
// rather than only users.is_any as the other tests do.
func TestAccSecurityRule_scope(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSecurityRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSecurityRuleConfig_scope(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("scope").AtMapKey("private_ips").AtMapKey("private_ips"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("10.0.0.0/8")})),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("scope").AtMapKey("public_ips").AtMapKey("public_ips"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("203.0.113.0/24")})),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("scope").AtMapKey("locations").AtMapKey("is_any"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("scope").AtMapKey("device_groups").AtMapKey("is_any"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("scope").AtMapKey("users").AtMapKey("is_any"), knownvalue.Bool(true)),
				},
			},
		},
	})
}

func testAccSecurityRuleConfig_attributes(rName, mode, description string) string {
	return fmt.Sprintf(`
resource "pb_security_rule" "test" {
  name = %[1]q
  mode = %[2]q
  %[3]s

  scope = {
    users = { is_any = true }
  }

  controls = {
    browser_history = { action = "disable" }
  }
}
`, rName, mode, description)
}

func testAccSecurityRuleConfig_scope(rName string) string {
	return fmt.Sprintf(`
resource "pb_security_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = {
    users         = { is_any = true }
    device_groups = { is_any = true }
    locations     = { is_any = true }
    private_ips   = { private_ips = ["10.0.0.0/8"] }
    public_ips    = { public_ips = ["203.0.113.0/24"] }
  }

  controls = {
    browser_history = { action = "disable" }
  }
}
`, rName)
}

// TestAccSecurityRule_positioning covers the placement directive and the priority
// it produces. positioning is write-only — the GET never returns it — so state
// keeps what was configured, while priority is server-assigned and read back.
func TestAccSecurityRule_positioning(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSecurityRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSecurityRuleConfig_positioning(rName, "top"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("positioning").AtMapKey("target").AtMapKey("position"),
						knownvalue.StringExact("top")),
					// Server-assigned.
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("priority"), knownvalue.NotNull()),
					// Not configured, and never returned: must be null, not unknown.
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("positioning").AtMapKey("target").AtMapKey("anchor"),
						knownvalue.Null()),
				},
			},
			{
				Config: testAccSecurityRuleConfig_positioning(rName, "bottom"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securityRuleResourceName,
						tfjsonpath.New("positioning").AtMapKey("target").AtMapKey("position"),
						knownvalue.StringExact("bottom")),
				},
			},
		},
	})
}

func testAccSecurityRuleConfig_positioning(rName, position string) string {
	return fmt.Sprintf(`
resource "pb_security_rule" "test" {
  name = %[1]q
  mode = "active"

  positioning = {
    target = { position = %[2]q }
  }

  controls = {
    browser_history = { action = "disable" }
  }
}
`, rName, position)
}
