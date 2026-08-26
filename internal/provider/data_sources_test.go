// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// Each data source is exercised against a resource created in the same config,
// so the assertions compare what the API returned with what Terraform just
// wrote. That also covers the draft configuration version: a group created here
// exists only in the draft, and a data source reading the active version would
// not find it at all.

func testAccUserGroupDataSourceConfig(rName string) string {
	return fmt.Sprintf(`
resource "pb_user_group" "test" {
  name     = %[1]q
  user_ids = []
}

data "pb_user_group" "test" {
  id = pb_user_group.test.id
}

data "pb_user_groups" "all" {
  depends_on = [pb_user_group.test]
}
`, rName)
}

func TestAccUserGroupDataSource(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserGroupDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccUserGroupDataSourceConfig(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					// The singular data source found the group we just created.
					statecheck.ExpectKnownValue("data.pb_user_group.test",
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue("data.pb_user_group.test",
						tfjsonpath.New("created_at"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("data.pb_user_group.test",
						tfjsonpath.New("last_updated"), knownvalue.NotNull()),

					// The list is non-empty and carries provider, which the
					// singular data source does not expose.
					statecheck.ExpectKnownValue("data.pb_user_groups.all",
						tfjsonpath.New("data").AtSliceIndex(0).AtMapKey("id"),
						knownvalue.NotNull()),
					statecheck.ExpectKnownValue("data.pb_user_groups.all",
						tfjsonpath.New("data").AtSliceIndex(0).AtMapKey("provider"),
						knownvalue.NotNull()),
					statecheck.ExpectKnownValue("data.pb_user_groups.all",
						tfjsonpath.New("page_info").AtMapKey("has_next_page"),
						knownvalue.Bool(false)),
				},
			},
		},
	})
}

func testAccDeviceGroupDataSourceConfig(rName string) string {
	return fmt.Sprintf(`
resource "pb_device_group" "test" {
  name     = %[1]q
  platform = "Desktop Browser"

  attributes = {
    screen_lock     = { enabled = true, negate = false }
    disk_encryption = { enabled = true, any_vendor = false, specific_vendors = ["Acronis"] }
    browser_brand = {
      enabled = true
      brands  = [{ brand = "Chrome", min_version = "120" }]
    }
  }
}

data "pb_device_group" "test" {
  id = pb_device_group.test.id
}

data "pb_device_groups" "all" {
  depends_on = [pb_device_group.test]
}
`, rName)
}

// The device group data sources carry the whole 28-check posture tree, converted
// by the same code as the resource but wrapped in a different generated type.
// These assertions reach into the nested lists, which is where a wrong pairing
// would show up.
func TestAccDeviceGroupDataSource(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckDeviceGroupDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccDeviceGroupDataSourceConfig(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.pb_device_group.test",
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue("data.pb_device_group.test",
						tfjsonpath.New("platform"), knownvalue.StringExact("Desktop Browser")),

					// The posture tree round-tripped through the shared conversion.
					statecheck.ExpectKnownValue("data.pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("screen_lock").AtMapKey("enabled"),
						knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("data.pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("disk_encryption").
							AtMapKey("specific_vendors").AtSliceIndex(0),
						knownvalue.StringExact("Acronis")),
					// A nested list element — the case objectList exists for.
					statecheck.ExpectKnownValue("data.pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("browser_brand").
							AtMapKey("brands").AtSliceIndex(0).AtMapKey("brand"),
						knownvalue.StringExact("Chrome")),

					// Audit fields, which the resource ignores.
					statecheck.ExpectKnownValue("data.pb_device_group.test",
						tfjsonpath.New("created_at"), knownvalue.NotNull()),

					statecheck.ExpectKnownValue("data.pb_device_groups.all",
						tfjsonpath.New("data").AtSliceIndex(0).AtMapKey("id"),
						knownvalue.NotNull()),
					statecheck.ExpectKnownValue("data.pb_device_groups.all",
						tfjsonpath.New("page_info").AtMapKey("has_next_page"),
						knownvalue.Bool(false)),
				},
			},
		},
	})
}

func testAccSecurityRulesDataSourceConfig(rName string) string {
	return fmt.Sprintf(`
resource "pb_security_section" "test" {
  name = "%[1]s-section"
}

resource "pb_security_rule" "test" {
  name = %[1]q
  mode = "active"

  scope    = { users = { is_any = true } }
  controls = { browser_history = { action = "disable" } }
}

# Everything in the policy.
data "pb_security_rules" "all" {
  depends_on = [pb_security_rule.test, pb_security_section.test]
}

# Filtered server-side by name.
data "pb_security_rules" "by_name" {
  name       = %[1]q
  depends_on = [pb_security_rule.test]
}
`, rName)
}

// The policy endpoint returns rules and sections interleaved; this creates one
// of each and asserts the section never appears in the data. It also checks the
// name filter is applied by the API rather than in HCL.
func TestAccSecurityRulesDataSource(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSectionDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSecurityRulesDataSourceConfig(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					// Exactly one match, and it is the rule — not the section,
					// which shares the policy listing.
					statecheck.ExpectKnownValue("data.pb_security_rules.by_name",
						tfjsonpath.New("data"), knownvalue.ListSizeExact(1)),
					statecheck.ExpectKnownValue("data.pb_security_rules.by_name",
						tfjsonpath.New("data").AtSliceIndex(0).AtMapKey("name"),
						knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue("data.pb_security_rules.by_name",
						tfjsonpath.New("data").AtSliceIndex(0).AtMapKey("type_"),
						knownvalue.StringExact("Rule")),
					statecheck.ExpectKnownValue("data.pb_security_rules.by_name",
						tfjsonpath.New("data").AtSliceIndex(0).AtMapKey("evaluation_order"),
						knownvalue.NotNull()),

					// The unfiltered listing has the baseline rules too, and still
					// no sections.
					statecheck.ExpectKnownValue("data.pb_security_rules.all",
						tfjsonpath.New("data").AtSliceIndex(0).AtMapKey("type_"),
						knownvalue.StringExact("Rule")),
					statecheck.ExpectKnownValue("data.pb_security_rules.all",
						tfjsonpath.New("page_info").AtMapKey("has_next_page"),
						knownvalue.Bool(false)),
				},
			},
		},
	})
}

// The other three families share the implementation, so they get a smoke test
// confirming each is wired to its own policy endpoint.
func TestAccRuleDataSources_allFamilies(t *testing.T) {
	for _, tfType := range []string{
		"pb_security_rules", "pb_sign_in_rules",
		"pb_customization_rules", "pb_access_and_data_rules",
	} {
		t.Run(tfType, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testAccPreCheck(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{
					{
						Config: fmt.Sprintf(`data %q "test" {}`, tfType),
						ConfigStateChecks: []statecheck.StateCheck{
							// Every tenant has baseline rules, so each family
							// returns at least one and each is a Rule.
							statecheck.ExpectKnownValue("data."+tfType+".test",
								tfjsonpath.New("data").AtSliceIndex(0).AtMapKey("type_"),
								knownvalue.StringExact("Rule")),
							statecheck.ExpectKnownValue("data."+tfType+".test",
								tfjsonpath.New("data").AtSliceIndex(0).AtMapKey("id"),
								knownvalue.NotNull()),
						},
					},
				},
			})
		})
	}
}

func testAccSignInRuleDataSourceConfig(rName string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name        = %[1]q
  mode        = "active"
  action      = "allow"
  description = "read back by the data source"

  scope = {
    users         = { is_any = true }
    device_groups = { is_any = true }
  }
}

data "pb_sign_in_rule" "test" {
  id = pb_sign_in_rule.test.id
}
`, rName)
}

// The singular rule data source shares its scope and section conversions with the
// resource, wrapped in a different generated type. Reaching into the scope
// dimensions is what would catch a wrong pairing between the two packages.
func TestAccSignInRuleDataSource(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSignInRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSignInRuleDataSourceConfig(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.pb_sign_in_rule.test",
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue("data.pb_sign_in_rule.test",
						tfjsonpath.New("action"), knownvalue.StringExact("allow")),
					statecheck.ExpectKnownValue("data.pb_sign_in_rule.test",
						tfjsonpath.New("mode"), knownvalue.StringExact("active")),
					statecheck.ExpectKnownValue("data.pb_sign_in_rule.test",
						tfjsonpath.New("description"),
						knownvalue.StringExact("read back by the data source")),
					// Server-assigned.
					statecheck.ExpectKnownValue("data.pb_sign_in_rule.test",
						tfjsonpath.New("priority"), knownvalue.NotNull()),

					// The shared scope conversion, through this package's types.
					statecheck.ExpectKnownValue("data.pb_sign_in_rule.test",
						tfjsonpath.New("scope").AtMapKey("users").AtMapKey("is_any"),
						knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("data.pb_sign_in_rule.test",
						tfjsonpath.New("scope").AtMapKey("device_groups").AtMapKey("is_any"),
						knownvalue.Bool(true)),
					// Dimensions the config never set are still populated by the API.
					statecheck.ExpectKnownValue("data.pb_sign_in_rule.test",
						tfjsonpath.New("scope").AtMapKey("locations").AtMapKey("is_any"),
						knownvalue.NotNull()),

					// A rule in no section reads back null rather than an empty object.
					statecheck.ExpectKnownValue("data.pb_sign_in_rule.test",
						tfjsonpath.New("section"), knownvalue.Null()),
				},
			},
		},
	})
}

func testAccSignInRuleScopeCompositionConfig(rName string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "source" {
  name   = "%[1]s-source"
  mode   = "active"
  action = "allow"

  scope = {
    users         = { is_any = true }
    device_groups = { is_any = true }
  }
}

data "pb_sign_in_rule" "source" {
  id = pb_sign_in_rule.source.id
}

# The point of aligning the read scope with the write scope: a data source's
# scope is fed straight into a resource, with no reshaping in HCL.
resource "pb_sign_in_rule" "copy" {
  name   = "%[1]s-copy"
  mode   = "active"
  action = "allow"

  scope = data.pb_sign_in_rule.source.scope
}
`, rName)
}

// The API describes scope twice — id arrays on write, {id,name} objects on read —
// and align_read_scope.py points the read schemas at the write shape so the two
// compose. This is the test that would fail if that transform were dropped: the
// data source's scope would no longer be assignable to a resource's.
func TestAccSignInRuleDataSource_scopeComposesIntoResource(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSignInRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSignInRuleScopeCompositionConfig(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("pb_sign_in_rule.copy",
						tfjsonpath.New("scope").AtMapKey("users").AtMapKey("is_any"),
						knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("pb_sign_in_rule.copy",
						tfjsonpath.New("scope").AtMapKey("device_groups").AtMapKey("is_any"),
						knownvalue.Bool(true)),
				},
			},
			{
				// And it settles: the copied scope round-trips unchanged.
				Config:   testAccSignInRuleScopeCompositionConfig(rName),
				PlanOnly: true,
			},
		},
	})
}

func testAccSecurityRuleDataSourceConfig(rName string) string {
	return fmt.Sprintf(`
resource "pb_security_rule" "test" {
  name        = %[1]q
  mode        = "active"
  description = "read back by the data source"

  scope = { users = { is_any = true } }

  controls = {
    browser_history = { action = "disable" }
    popups          = { action = "block", excluded_domains = ["example.com"] }

    # A nested list, which is where objectList does its work.
    allowed_or_blocked_extensions = {
      mode       = "allowByList"
      extensions = [{ id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }]
    }

    # A flattened discriminated union.
    authentication_factor = {
      method   = "pinCode"
      pin_code = { min_length = 6, max_failed_attempts = 5 }
    }
  }
}

data "pb_security_rule" "test" {
  id = pb_security_rule.test.id
}
`, rName)
}

// The security_rule data source shares its controls tree with the resource — 79
// generated types, wrapped in a different package. These assertions reach into a
// nested list and the flattened union, which is where a wrong pairing would show.
func TestAccSecurityRuleDataSource(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSecurityRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSecurityRuleDataSourceConfig(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.pb_security_rule.test",
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue("data.pb_security_rule.test",
						tfjsonpath.New("description"),
						knownvalue.StringExact("read back by the data source")),

					// Flat control.
					statecheck.ExpectKnownValue("data.pb_security_rule.test",
						tfjsonpath.New("controls").AtMapKey("browser_history").AtMapKey("action"),
						knownvalue.StringExact("disable")),
					// A control carrying a plain string list.
					statecheck.ExpectKnownValue("data.pb_security_rule.test",
						tfjsonpath.New("controls").AtMapKey("popups").AtMapKey("excluded_domains").
							AtSliceIndex(0),
						knownvalue.StringExact("example.com")),
					// A nested object list — the objectList path.
					statecheck.ExpectKnownValue("data.pb_security_rule.test",
						tfjsonpath.New("controls").AtMapKey("allowed_or_blocked_extensions").
							AtMapKey("extensions").AtSliceIndex(0).AtMapKey("id"),
						knownvalue.StringExact("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
					// The flattened discriminated union.
					statecheck.ExpectKnownValue("data.pb_security_rule.test",
						tfjsonpath.New("controls").AtMapKey("authentication_factor").
							AtMapKey("pin_code").AtMapKey("min_length"),
						knownvalue.Int64Exact(6)),

					// Shared scope conversion, and a rule in no section.
					statecheck.ExpectKnownValue("data.pb_security_rule.test",
						tfjsonpath.New("scope").AtMapKey("users").AtMapKey("is_any"),
						knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("data.pb_security_rule.test",
						tfjsonpath.New("section"), knownvalue.Null()),
				},
			},
		},
	})
}

func testAccCustomizationRuleDataSourceConfig(rName string) string {
	return fmt.Sprintf(`
resource "pb_customization_rule" "test" {
  name        = %[1]q
  mode        = "active"
  description = "read back by the data source"

  scope = { users = { is_any = true } }

  controls = {
    incognito = { action = "block" }

    # A nested list, converted through objectList.
    admin_messages = {
      mode = "enabled"
      messages = [{
        title       = "notice"
        description = "read back by the data source"
      }]
    }
  }
}

data "pb_customization_rule" "test" {
  id = pb_customization_rule.test.id
}
`, rName)
}

// customization_rule has the largest controls tree of the three sharing the
// conversion — 94 generated types — so this reaches into a nested list element,
// which is where a wrong pairing between the packages would surface.
func TestAccCustomizationRuleDataSource(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckCustomizationRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccCustomizationRuleDataSourceConfig(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.pb_customization_rule.test",
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue("data.pb_customization_rule.test",
						tfjsonpath.New("controls").AtMapKey("incognito").AtMapKey("action"),
						knownvalue.StringExact("block")),
					statecheck.ExpectKnownValue("data.pb_customization_rule.test",
						tfjsonpath.New("controls").AtMapKey("admin_messages").
							AtMapKey("messages").AtSliceIndex(0).AtMapKey("title"),
						knownvalue.StringExact("notice")),
					statecheck.ExpectKnownValue("data.pb_customization_rule.test",
						tfjsonpath.New("scope").AtMapKey("users").AtMapKey("is_any"),
						knownvalue.Bool(true)),
				},
			},
		},
	})
}

func testAccAccessAndDataRuleDataSourceConfig(rName string) string {
	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name        = %[1]q
  mode        = "active"
  description = "read back by the data source"

  scope = { users = { is_any = true } }

  access = { action = "allow" }

  # saas.specific holds a nested list of url objects, which is the shape the read
  # schema had to be aligned to.
  #
  # Both urls are written in a form the server stores verbatim. A non-strict url
  # without a path is rewritten to "<url>/*" on create, which the resource cannot
  # round-trip: url is Optional, so state has to equal config. Not this data
  # source's problem, but the reason the fixture looks the way it does.
  applications = {
    saas = {
      access_mode = "specific"
      specific = {
        urls = [
          { url = "https://example.com", strict_mode = true },
          { url = "https://example.org/*" },
        ]
      }
    }
  }

  tracking = { log_level = "on" }
}

data "pb_access_and_data_rule" "test" {
  id = pb_access_and_data_rule.test.id
}
`, rName)
}

// access_and_data_rule is the largest of the four trees, and the only one whose
// applications field had a read shape of its own. Reaching into the nested url
// list is what would catch a wrong pairing between the two packages.
//
// strict_mode is checked as null on purpose: the response returns each url as a
// bare string, so a data source has nothing to recover it from.
func TestAccAccessAndDataRuleDataSource(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckAccessAndDataRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccAccessAndDataRuleDataSourceConfig(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.pb_access_and_data_rule.test",
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue("data.pb_access_and_data_rule.test",
						tfjsonpath.New("access").AtMapKey("action"),
						knownvalue.StringExact("allow")),
					statecheck.ExpectKnownValue("data.pb_access_and_data_rule.test",
						tfjsonpath.New("applications").AtMapKey("saas").AtMapKey("access_mode"),
						knownvalue.StringExact("specific")),
					statecheck.ExpectKnownValue("data.pb_access_and_data_rule.test",
						tfjsonpath.New("applications").AtMapKey("saas").AtMapKey("specific").
							AtMapKey("urls").AtSliceIndex(0).AtMapKey("url"),
						knownvalue.StringExact("https://example.com")),
					statecheck.ExpectKnownValue("data.pb_access_and_data_rule.test",
						tfjsonpath.New("applications").AtMapKey("saas").AtMapKey("specific").
							AtMapKey("urls").AtSliceIndex(0).AtMapKey("strict_mode"),
						knownvalue.Null()),
					statecheck.ExpectKnownValue("data.pb_access_and_data_rule.test",
						tfjsonpath.New("scope").AtMapKey("users").AtMapKey("is_any"),
						knownvalue.Bool(true)),
				},
			},
		},
	})
}
