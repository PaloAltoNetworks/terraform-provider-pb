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

const signInRuleResourceName = "pb_sign_in_rule.test"

// These use resource.Test rather than resource.ParallelTest, deliberately.
// Creating policy rules concurrently in one tenant makes the API fail with
// INTERNAL_ERROR ("Failed to create rule"); see KNOWN_ISSUES.md.

func TestAccSignInRule_basic(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSignInRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSignInRuleConfig_basic(rName, "block"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("action"), knownvalue.StringExact("block")),
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("mode"), knownvalue.StringExact("active")),
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("id"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("priority"), knownvalue.NotNull()),
				},
			},
			{
				ResourceName:      signInRuleResourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccSignInRule_attributes covers updating action and mode, and setting,
// changing and then removing description. Removal is the interesting case:
// description is Optional-only so a null config clears it, and the API's "" is
// normalised back to null.
func TestAccSignInRule_attributes(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSignInRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSignInRuleConfig_attributes(rName, "block", "active", `description = "first"`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("description"), knownvalue.StringExact("first")),
				},
			},
			{
				Config: testAccSignInRuleConfig_attributes(rName, "prompt", "disabled", `description = "second"`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("action"), knownvalue.StringExact("prompt")),
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("mode"), knownvalue.StringExact("disabled")),
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("description"), knownvalue.StringExact("second")),
				},
			},
			{
				// description removed entirely.
				Config: testAccSignInRuleConfig_attributes(rName, "prompt", "disabled", ""),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("description"), knownvalue.Null()),
				},
			},
		},
	})
}

// TestAccSignInRule_scope exercises all five scope dimensions with real lists.
func TestAccSignInRule_scope(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSignInRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSignInRuleConfig_scope(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("scope").AtMapKey("private_ips").AtMapKey("private_ips"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("10.0.0.0/8")})),
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("scope").AtMapKey("public_ips").AtMapKey("public_ips"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("203.0.113.0/24")})),
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("scope").AtMapKey("users").AtMapKey("is_any"), knownvalue.Bool(true)),
				},
			},
		},
	})
}

// TestAccSignInRule_positioning covers the write-only placement directive and the
// priority it produces.
func TestAccSignInRule_positioning(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSignInRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSignInRuleConfig_positioning(rName, "top"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("positioning").AtMapKey("target").AtMapKey("position"),
						knownvalue.StringExact("top")),
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("priority"), knownvalue.NotNull()),
					// Not configured, and never returned: must be null, not unknown.
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("positioning").AtMapKey("target").AtMapKey("anchor"),
						knownvalue.Null()),
				},
			},
			{
				Config: testAccSignInRuleConfig_positioning(rName, "bottom"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(signInRuleResourceName,
						tfjsonpath.New("positioning").AtMapKey("target").AtMapKey("position"),
						knownvalue.StringExact("bottom")),
				},
			},
		},
	})
}

func TestAccSignInRule_disappears(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSignInRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config:             testAccSignInRuleConfig_basic(rName, "block"),
				Check:              testAccCheckSignInRuleDisappears(t, signInRuleResourceName),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func testAccSignInRuleConfig_basic(rName, action string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name   = %[1]q
  mode   = "active"
  action = %[2]q

  scope = {
    users = { is_any = true }
  }
}
`, rName, action)
}

func testAccSignInRuleConfig_attributes(rName, action, mode, description string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name   = %[1]q
  mode   = %[3]q
  action = %[2]q
  %[4]s

  scope = {
    users = { is_any = true }
  }
}
`, rName, action, mode, description)
}

func testAccSignInRuleConfig_scope(rName string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name   = %[1]q
  mode   = "active"
  action = "block"

  scope = {
    users         = { is_any = true }
    device_groups = { is_any = true }
    locations     = { is_any = true }
    private_ips   = { private_ips = ["10.0.0.0/8"] }
    public_ips    = { public_ips = ["203.0.113.0/24"] }
  }
}
`, rName)
}

func testAccSignInRuleConfig_positioning(rName, position string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name   = %[1]q
  mode   = "active"
  action = "block"

  positioning = {
    target = { position = %[2]q }
  }
}
`, rName, position)
}

func testAccCheckSignInRuleDisappears(t *testing.T, name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not found in state", name)
		}
		id := rs.Primary.Attributes["id"]
		c := signInRuleClient{http: testAccClient(t)}
		if err := c.DeleteSignInRule(context.Background(), id); err != nil {
			return fmt.Errorf("deleting sign-in rule (%s) out of band: %w", id, err)
		}
		return nil
	}
}

func testAccCheckSignInRuleDestroy(s *terraform.State) error {
	var c *signInRuleClient
	ctx := context.Background()

	for _, rs := range s.RootModule().Resources {
		if rs.Type != "pb_sign_in_rule" {
			continue
		}
		if c == nil {
			raw, err := testAccDestroyClient()
			if err != nil {
				return err
			}
			c = &signInRuleClient{http: raw}
		}
		id := rs.Primary.Attributes["id"]
		_, err := c.GetSignInRule(ctx, id)
		if errors.Is(err, client.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking sign-in rule (%s) was destroyed: %w", id, err)
		}
		return fmt.Errorf("sign-in rule (%s) still exists", id)
	}
	return nil
}
