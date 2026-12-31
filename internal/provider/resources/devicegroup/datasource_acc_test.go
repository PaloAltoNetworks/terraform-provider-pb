// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup_test

import (
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
)

const dataAddress = "data.prismabrowser_device_group.test"

const dataSourceByID = `
data "prismabrowser_device_group" "test" {
  id = prismabrowser_device_group.test.id
}
`

func dataCheck(attribute string, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(dataAddress, tfjsonpath.New(attribute), want)
}

// sameAsResource compares a top-level attribute of the data source with the resource that created the group.
func sameAsResource(attribute string) statecheck.StateCheck {
	return statecheck.CompareValuePairs(address, tfjsonpath.New(attribute), dataAddress, tfjsonpath.New(attribute), compare.ValuesSame())
}

// With every check enabled the resource state is the server's view, so the data source must match it check for check.
func TestAccDeviceGroupDataSource_byID(t *testing.T) {
	for platform, checks := range map[string]string{desktop: desktopChecks, mobile: mobileChecks} {
		t.Run(platform, func(t *testing.T) {
			name := acctest.RandName()

			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { acctest.PreCheck(t) },
				ProtoV6ProviderFactories: acctest.ProviderFactories,
				CheckDestroy:             checkDestroy(t),
				Steps: []resource.TestStep{
					{
						Config: config(name, platform, checks) + dataSourceByID,
						ConfigStateChecks: []statecheck.StateCheck{
							sameAsResource("id"),
							sameAsResource("attributes"),
							dataCheck("name", knownvalue.StringExact(name)),
							dataCheck("platform", knownvalue.StringExact(platform)),
							dataCheck("devices", knownvalue.ListExact([]knownvalue.Check{})),
							statecheck.ExpectKnownValue(dataAddress, at("device_manufacturer", "enabled"), knownvalue.Bool(true)),
						},
					},
				},
			})
		})
	}
}

// GET omits a disabled check, so the data source shows an object of null checks where the resource keeps the configured one.
func TestAccDeviceGroupDataSource_disabledCheckIsAbsent(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: config(name, desktop, `screen_lock = { enabled = true }`) + dataSourceByID,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(dataAddress, at("screen_lock", "enabled"), knownvalue.Bool(true)),
				},
			},
			{
				Config: config(name, desktop, `screen_lock = { enabled = false }`) + dataSourceByID,
				ConfigStateChecks: []statecheck.StateCheck{
					stateAt(at("screen_lock", "enabled"), knownvalue.Bool(false)),
					statecheck.ExpectKnownValue(dataAddress, tfjsonpath.New("attributes"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue(dataAddress, at("screen_lock"), knownvalue.Null()),
				},
			},
		},
	})
}

func TestAccDeviceGroupDataSource_notFound(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      `data "prismabrowser_device_group" "test" { id = "` + randomID() + `" }`,
				ExpectError: regexp.MustCompile(`Device Group not found`),
			},
		},
	})
}

// The name is matched exactly, so the data source finds the same group the resource created.
func TestAccDeviceGroupDataSource_byName(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: config(name, desktop, desktopChecks) + `
data "prismabrowser_device_group" "test" {
  name = prismabrowser_device_group.test.name
}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					sameAsResource("id"),
					sameAsResource("attributes"),
					dataCheck("name", knownvalue.StringExact(name)),
				},
			},
		},
	})
}

// The server's name filter matches substrings, so a group whose name only starts with the one asked for must not count.
func TestAccDeviceGroupDataSource_byNameIsExact(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: config(name+"-longer", desktop, desktopChecks) + `
data "prismabrowser_device_group" "test" {
  name       = "` + name + `"
  depends_on = [prismabrowser_device_group.test]
}
`,
				ExpectError: regexp.MustCompile(`Device Group not found`),
			},
		},
	})
}
