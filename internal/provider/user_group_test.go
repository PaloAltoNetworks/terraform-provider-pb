// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func TestAccUserGroup_Create(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccUserGroupConfig("test-group-1", `["user1", "user2"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pb_user_group.test", "name", "test-group-1"),
					resource.TestCheckResourceAttr("pb_user_group.test", "user_ids.#", "2"),
				),
			},
		},
	})
}

func TestAccUserGroup_Update(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccUserGroupConfig("test-group-2", `["user1"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pb_user_group.test", "user_ids.#", "1"),
				),
			},
			{
				Config: testAccUserGroupConfig("test-group-2", `["user1", "user3"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pb_user_group.test", "user_ids.#", "2"),
				),
			},
		},
	})
}

func testAccUserGroupConfig(name, userIds string) string {
	return fmt.Sprintf(`
resource "pb_user_group" "test" {
  name     = %[1]q
  user_ids = %[2]s
}
`, name, userIds)
}
