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

const deviceGroupResourceName = "pb_device_group.test"

func testAccDeviceGroupBasic(name string) string {
	return fmt.Sprintf(`
resource "pb_device_group" "test" {
  name     = %[1]q
  platform = "Desktop Browser"
}
`, name)
}

func testAccDeviceGroupAttributes(name string) string {
	return fmt.Sprintf(`
resource "pb_device_group" "test" {
  name     = %[1]q
  platform = "Desktop Browser"

  attributes = {
    # enabled + negate, the commonest shape
    screen_lock = {
      enabled = true
      negate  = false
    }

    # enabled + a plain string list
    serial_number = {
      enabled = true
      serials = ["LAPTOP001", "DESKTOP001"]
    }

    # any vendor / named vendors. The vendor names are a 99-member enum of real
    # companies; codegen drops the enum for list elements, so an invalid value is
    # only caught by the API at apply time (KNOWN_ISSUES).
    disk_encryption = {
      enabled          = true
      any_vendor       = false
      specific_vendors = ["Acronis"]
    }

    # a list of objects
    browser_brand = {
      enabled = true
      brands = [
        { brand = "Chrome", min_version = "120" },
        { brand = "Edge" },
      ]
    }

    # object of objects
    os_password = {
      enabled    = true
      min_length = 12
      max_age    = 90
      complexity = { enabled = true }
    }
  }
}
`, name)
}

// testAccDeviceGroupRepeatedNames exercises the four checks whose nested leaf
// names collide across the tree — macOS/win under both file_existence and
// running_processes, and systems under both device_management and
// mobile_device_management. Codegen gives each its own Go type; a wrong pairing
// would put windows fields under the macOS list, which only shows up here.
func testAccDeviceGroupRepeatedNames(name string) string {
	return fmt.Sprintf(`
resource "pb_device_group" "test" {
  name     = %[1]q
  platform = "Desktop Browser"

  attributes = {
    file_existence = {
      enabled = true
      mac_os  = [{ path = "/Applications/Some.app", team_identifier = "ABCDE12345" }]
      win     = [{ path = "C:\\Program Files\\Some\\some.exe", certificate_thumbprint = "AA:BB:CC" }]
    }

    running_processes = {
      enabled = true
      mac_os  = [{ name = "someagent", team_identifier = "ABCDE12345" }]
      win     = [{ name = "someagent.exe", certificate_thumbprint = "AA:BB:CC" }]
    }

    device_management = {
      enabled = true
      systems = [{ name = "Microsoft Intune", domains = ["corp.example.com"] }]
    }

    os_version = {
      enabled = true
      windows = {
        any      = false
        versions = [{ enabled = true, major = "11", min_build_number = "22000", editions = ["Pro"] }]
      }
      mac_os = {
        any      = false
        versions = [{ enabled = true, major = "14", min_minor_version = "2" }]
      }
      linux = {
        any      = false
        versions = [{ enabled = true, distro = "Ubuntu", min_version = "22.04" }]
      }
    }
  }
}
`, name)
}

func TestAccDeviceGroup_basic(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccDeviceGroupBasic(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("platform"), knownvalue.StringExact("Desktop Browser")),
				},
			},
			{
				ResourceName:      "pb_device_group.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				// Rename in place: the id must survive.
				Config: testAccDeviceGroupBasic(rName + "-renamed"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("name"), knownvalue.StringExact(rName+"-renamed")),
				},
			},
		},
	})
}

func TestAccDeviceGroup_attributes(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccDeviceGroupAttributes(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("screen_lock").AtMapKey("enabled"),
						knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("serial_number").AtMapKey("serials"),
						knownvalue.ListExact([]knownvalue.Check{
							knownvalue.StringExact("LAPTOP001"),
							knownvalue.StringExact("DESKTOP001"),
						})),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("browser_brand").AtMapKey("brands").
							AtSliceIndex(0).AtMapKey("brand"),
						knownvalue.StringExact("Chrome")),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("os_password").AtMapKey("complexity").
							AtMapKey("enabled"),
						knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("os_password").AtMapKey("min_length"),
						knownvalue.Int64Exact(12)),
				},
			},
			{
				ResourceName:      "pb_device_group.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccDeviceGroup_repeatedNestedNames(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccDeviceGroupRepeatedNames(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					// file_existence keys on path, running_processes on name: if the
					// two got crossed, these would not both hold.
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("file_existence").AtMapKey("mac_os").
							AtSliceIndex(0).AtMapKey("path"),
						knownvalue.StringExact("/Applications/Some.app")),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("running_processes").AtMapKey("mac_os").
							AtSliceIndex(0).AtMapKey("name"),
						knownvalue.StringExact("someagent")),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("running_processes").AtMapKey("win").
							AtSliceIndex(0).AtMapKey("name"),
						knownvalue.StringExact("someagent.exe")),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("device_management").AtMapKey("systems").
							AtSliceIndex(0).AtMapKey("name"),
						knownvalue.StringExact("Microsoft Intune")),
					// Each osVersion family has its own version shape.
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("os_version").AtMapKey("windows").
							AtMapKey("versions").AtSliceIndex(0).AtMapKey("min_build_number"),
						knownvalue.StringExact("22000")),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("os_version").AtMapKey("mac_os").
							AtMapKey("versions").AtSliceIndex(0).AtMapKey("min_minor_version"),
						knownvalue.StringExact("2")),
					statecheck.ExpectKnownValue("pb_device_group.test",
						tfjsonpath.New("attributes").AtMapKey("os_version").AtMapKey("linux").
							AtMapKey("versions").AtSliceIndex(0).AtMapKey("distro"),
						knownvalue.StringExact("Ubuntu")),
				},
			},
			{
				ResourceName:      "pb_device_group.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccDeviceGroup_disappears(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckDeviceGroupDestroy,
		Steps: []resource.TestStep{
			{
				Config:             testAccDeviceGroupBasic(rName),
				Check:              testAccCheckDeviceGroupDisappears(t, deviceGroupResourceName),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func testAccCheckDeviceGroupDisappears(t *testing.T, name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not found in state", name)
		}
		id := rs.Primary.Attributes["id"]
		c := deviceGroupClient{http: testAccClient(t)}
		if err := c.DeleteDeviceGroup(context.Background(), id); err != nil {
			return fmt.Errorf("deleting device group (%s) out of band: %w", id, err)
		}
		return nil
	}
}

// testAccCheckDeviceGroupDestroy asserts every group in state is gone from the API.
func testAccCheckDeviceGroupDestroy(s *terraform.State) error {
	var c *deviceGroupClient
	ctx := context.Background()

	for _, rs := range s.RootModule().Resources {
		if rs.Type != "pb_device_group" {
			continue
		}
		if c == nil {
			// Built lazily so a test with no managed groups needs no credentials.
			raw, err := testAccDestroyClient()
			if err != nil {
				return err
			}
			c = &deviceGroupClient{http: raw}
		}
		id := rs.Primary.Attributes["id"]
		_, err := c.GetDeviceGroup(ctx, id)
		if errors.Is(err, client.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking device group (%s) was destroyed: %w", id, err)
		}
		return fmt.Errorf("device group (%s) still exists", id)
	}
	return nil
}
