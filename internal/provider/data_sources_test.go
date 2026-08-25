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
