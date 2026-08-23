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

// TestAccCustomizationRule_flatControls covers the non-action control shapes:
// a required discriminator with dependent optional fields, an enum, an int and a
// list, all round-tripping through the API.
func TestAccCustomizationRule_flatControls(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckCustomizationRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccCustomizationRuleConfig_flatControls(rName, "Acme Corp", 7),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("company_name").AtMapKey("name"),
						knownvalue.StringExact("Acme Corp")),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("cached_session_duration").AtMapKey("duration_days"),
						knownvalue.Int64Exact(7)),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("on_browser_startup").AtMapKey("urls_to_open"),
						knownvalue.ListExact([]knownvalue.Check{
							knownvalue.StringExact("https://example.com/"),
						})),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("theme_color").AtMapKey("mode"),
						knownvalue.StringExact("custom")),
				},
			},
			{
				Config: testAccCustomizationRuleConfig_flatControls(rName, "Globex", 30),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("company_name").AtMapKey("name"),
						knownvalue.StringExact("Globex")),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("cached_session_duration").AtMapKey("duration_days"),
						knownvalue.Int64Exact(30)),
				},
			},
		},
	})
}

func testAccCustomizationRuleConfig_flatControls(rName, company string, days int) string {
	return fmt.Sprintf(`
resource "pb_customization_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = {
    users = { is_any = true }
  }

  controls = {
    company_name = {
      mode = "setName"
      name = %[2]q
    }
    cached_session_duration = {
      mode          = "custom"
      duration_days = %[3]d
    }
    theme_color = {
      mode  = "custom"
      color = "#112233"
    }
    on_browser_startup = {
      action       = "openUrls"
      urls_to_open = ["https://example.com/"]
    }
  }
}
`, rName, company, days)
}

// TestAccCustomizationRule_nestedControls exercises the controls that nest, which
// is where the conversions are most likely to be wrong: lists of objects, objects
// inside those objects, and the enterprise_browser_policies value that the spec
// leaves untyped and the codegen models as a jsonencode'd string.
func TestAccCustomizationRule_nestedControls(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckCustomizationRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccCustomizationRuleConfig_nestedControls(rName, "Welcome"),
				ConfigStateChecks: []statecheck.StateCheck{
					// list of objects
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("admin_messages").AtMapKey("messages"),
						knownvalue.ListSizeExact(1)),
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("admin_messages").AtMapKey("messages").
							AtSliceIndex(0).AtMapKey("title"),
						knownvalue.StringExact("Welcome")),
					// list of objects, each holding a list
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("auto_launch_external_applications").
							AtMapKey("rules").AtSliceIndex(0).AtMapKey("allowed_origins"),
						knownvalue.ListExact([]knownvalue.Check{
							knownvalue.StringExact("https://example.com"),
						})),
					// object inside an object
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("internal_network_detection").
							AtMapKey("host_detection").AtMapKey("fqdn"),
						knownvalue.StringExact("intranet.example.com")),
					// the untyped spec value, carried as encoded JSON
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("enterprise_browser_policies").
							AtMapKey("policies").AtSliceIndex(0).AtMapKey("value"),
						knownvalue.StringExact(`["bad.example.com"]`)),
				},
			},
			{
				Config: testAccCustomizationRuleConfig_nestedControls(rName, "Updated"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(customizationRuleResourceName,
						tfjsonpath.New("controls").AtMapKey("admin_messages").AtMapKey("messages").
							AtSliceIndex(0).AtMapKey("title"),
						knownvalue.StringExact("Updated")),
				},
			},
		},
	})
}

func testAccCustomizationRuleConfig_nestedControls(rName, title string) string {
	return fmt.Sprintf(`
resource "pb_customization_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = {
    users = { is_any = true }
  }

  controls = {
    admin_messages = {
      mode = "enabled"
      messages = [{
        title       = %[2]q
        description = "posted by the acceptance suite"
      }]
    }

    auto_launch_external_applications = {
      action = "bypassPrompt"
      rules = [{
        protocol        = "msteams"
        allowed_origins = ["https://example.com"]
      }]
    }

    internal_network_detection = {
      action          = "enabled"
      agent_detection = true
      host_detection = {
        fqdn                  = "intranet.example.com"
        expected_ip_addresses = ["10.1.2.3"]
      }
    }

    enterprise_browser_policies = {
      mode = "enabled"
      policies = [{
        # The API validates policy names against a whitelist, and the value must
        # match the policy's own type — URLBlocklist takes a list of strings.
        policy = "URLBlocklist"
        value  = jsonencode(["bad.example.com"])
      }]
    }
  }
}
`, rName, title)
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
