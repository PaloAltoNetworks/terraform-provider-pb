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

const customizationRuleResourceName = "pb_customization_rule.test"

// resource.Test rather than ParallelTest: the API fails on concurrent policy
// rule creation (KNOWN_ISSUES.md).

func TestAccCustomizationRule_basic(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckCustomizationRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccCustomizationRuleConfig_basic(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("id"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("priority"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("incognito").AtMapKey("action"),
						knownvalue.StringExact("block")),
					// A control never configured must be null, not unknown.
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("desktop_sharing"), knownvalue.Null()),
				},
			},
			{
				ResourceName:      customizationRuleResourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccCustomizationRule_actionControls adds, changes and removes controls from
// the action-only family, asserting a removed one returns to null.
func TestAccCustomizationRule_actionControls(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckCustomizationRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccCustomizationRuleConfig_controls(rName, "block", false),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("incognito").AtMapKey("action"),
						knownvalue.StringExact("block")),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("report_an_issue"), knownvalue.Null()),
				},
			},
			{
				Config: testAccCustomizationRuleConfig_controls(rName, "allow", true),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("incognito").AtMapKey("action"),
						knownvalue.StringExact("allow")),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("report_an_issue").AtMapKey("action"),
						knownvalue.StringExact("enable")),
				},
			},
			{
				Config: testAccCustomizationRuleConfig_controls(rName, "allow", false),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("report_an_issue"), knownvalue.Null()),
				},
			},
		},
	})
}

func TestAccCustomizationRule_disappears(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckCustomizationRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config:             testAccCustomizationRuleConfig_basic(rName),
				Check:              testAccCheckCustomizationRuleDisappears(t, customizationRuleResourceName),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func testAccCustomizationRuleConfig_basic(rName string) string {
	return fmt.Sprintf(`
resource "pb_customization_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = {
    users = { is_any = true }
  }

  controls = {
    incognito = { action = "block" }
  }
}
`, rName)
}

func testAccCustomizationRuleConfig_controls(rName, incognito string, withReport bool) string {
	report := ""
	if withReport {
		report = `    report_an_issue = { action = "enable" }`
	}
	return fmt.Sprintf(`
resource "pb_customization_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = {
    users = { is_any = true }
  }

  controls = {
    incognito = { action = %[2]q }
%[3]s
  }
}
`, rName, incognito, report)
}

func testAccCheckCustomizationRuleDisappears(t *testing.T, name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not found in state", name)
		}
		id := rs.Primary.Attributes["id"]
		c := customizationRuleClient{http: testAccClient(t)}
		if err := c.DeleteCustomizationRule(context.Background(), id); err != nil {
			return fmt.Errorf("deleting customization rule (%s) out of band: %w", id, err)
		}
		return nil
	}
}

func testAccCheckCustomizationRuleDestroy(s *terraform.State) error {
	var c *customizationRuleClient
	ctx := context.Background()

	for _, rs := range s.RootModule().Resources {
		if rs.Type != "pb_customization_rule" {
			continue
		}
		if c == nil {
			raw, err := testAccDestroyClient()
			if err != nil {
				return err
			}
			c = &customizationRuleClient{http: raw}
		}
		id := rs.Primary.Attributes["id"]
		_, err := c.GetCustomizationRule(ctx, id)
		if errors.Is(err, client.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking customization rule (%s) was destroyed: %w", id, err)
		}
		return fmt.Errorf("customization rule (%s) still exists", id)
	}
	return nil
}
