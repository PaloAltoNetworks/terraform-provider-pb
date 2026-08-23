// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build acctest_access_and_data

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

const accessAndDataRuleResourceName = "pb_access_and_data_rule.test"

// resource.Test rather than ParallelTest: the API fails on concurrent policy
// rule creation (KNOWN_ISSUES.md).

func TestAccAccessAndDataRule_basic(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckAccessAndDataRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccAccessAndDataRuleConfig_basic(rName, "allow"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("access").AtMapKey("action"), knownvalue.StringExact("allow")),
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("tracking").AtMapKey("log_level"), knownvalue.StringExact("on")),
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("id"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("priority"), knownvalue.NotNull()),
				},
			},
			{
				Config: testAccAccessAndDataRuleConfig_basic(rName, "block"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("access").AtMapKey("action"), knownvalue.StringExact("block")),
				},
			},
			{
				ResourceName:      accessAndDataRuleResourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccAccessAndDataRule_disappears(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckAccessAndDataRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config:             testAccAccessAndDataRuleConfig_basic(rName, "allow"),
				Check:              testAccCheckAccessAndDataRuleDisappears(t, accessAndDataRuleResourceName),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func testAccAccessAndDataRuleConfig_basic(rName, action string) string {
	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = {
    users = { is_any = true }
  }

  access = { action = %[2]q }

  # applications carries minProperties: 1, so at least one category must be set.
  applications = {
    saas = { access_mode = "any" }
  }

  tracking = { log_level = "on" }
}
`, rName, action)
}

func testAccCheckAccessAndDataRuleDisappears(t *testing.T, name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not found in state", name)
		}
		id := rs.Primary.Attributes["id"]
		c := accessDataRuleClient{http: testAccClient(t)}
		if err := c.DeleteAccessAndDataRule(context.Background(), id); err != nil {
			return fmt.Errorf("deleting access and data rule (%s) out of band: %w", id, err)
		}
		return nil
	}
}

func testAccCheckAccessAndDataRuleDestroy(s *terraform.State) error {
	var c *accessDataRuleClient
	ctx := context.Background()

	for _, rs := range s.RootModule().Resources {
		if rs.Type != "pb_access_and_data_rule" {
			continue
		}
		if c == nil {
			raw, err := testAccDestroyClient()
			if err != nil {
				return err
			}
			c = &accessDataRuleClient{http: raw}
		}
		id := rs.Primary.Attributes["id"]
		_, err := c.GetAccessAndDataRule(ctx, id)
		if errors.Is(err, client.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking access and data rule (%s) was destroyed: %w", id, err)
		}
		return fmt.Errorf("access and data rule (%s) still exists", id)
	}
	return nil
}
