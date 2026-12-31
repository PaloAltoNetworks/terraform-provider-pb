// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup_test

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
)

// The data source reads a group by the id the resource just assigned.
func TestAccUserGroupDataSource_byID(t *testing.T) {
	name := acctest.RandName()
	ids := userIDs(t, 2)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configMembers(name, ids...) + `
data "prismabrowser_user_group" "test" {
  id = prismabrowser_user_group.test.id
}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.prismabrowser_user_group.test", tfjsonpath.New("name"), knownvalue.StringExact(name)),
					statecheck.ExpectKnownValue("data.prismabrowser_user_group.test", tfjsonpath.New("user_ids"), members(ids...)),
				},
			},
		},
	})
}

// An id that names no group is an error that says so, not an empty group.
func TestAccUserGroupDataSource_unknownID(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "prismabrowser_user_group" "test" {
  id = %q
}
`, randomID()),
				ExpectError: regexp.MustCompile(`(?i)user group not found`),
			},
		},
	})
}

// The name is matched exactly, so the data source finds the same group the resource created.
func TestAccUserGroupDataSource_byName(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configMembers(name) + `
data "prismabrowser_user_group" "test" {
  name = prismabrowser_user_group.test.name
}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.CompareValuePairs("prismabrowser_user_group.test", tfjsonpath.New("id"), "data.prismabrowser_user_group.test", tfjsonpath.New("id"), compare.ValuesSame()),
					statecheck.ExpectKnownValue("data.prismabrowser_user_group.test", tfjsonpath.New("user_ids"), members()),
				},
			},
		},
	})
}

// A name that no group carries is an error that says so.
func TestAccUserGroupDataSource_unknownName(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "prismabrowser_user_group" "test" {
  name = %q
}
`, acctest.RandName()),
				ExpectError: regexp.MustCompile(`(?i)user group not found`),
			},
		},
	})
}
