// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestAccUserGroup_CreateAndRead(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccUserGroupConfig("tf-test-group-1", `["test-user-1", "test-user-2"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pb_user_group.test", "name", "tf-test-group-1"),
					resource.TestCheckResourceAttr("pb_user_group.test", "user_ids.#", "2"),
					resource.TestCheckTypeSetElemAttr("pb_user_group.test", "user_ids.*", "test-user-1"),
					resource.TestCheckTypeSetElemAttr("pb_user_group.test", "user_ids.*", "test-user-2"),
					resource.TestCheckResourceAttrSet("pb_user_group.test", "id"),
					resource.TestCheckResourceAttrSet("pb_user_group.test", "user_group_id"),
					resource.TestCheckResourceAttrSet("pb_user_group.test", "created_at"),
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
				Config: testAccUserGroupConfig("tf-test-group-2", `["test-user-1"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pb_user_group.test", "user_ids.#", "1"),
					resource.TestCheckTypeSetElemAttr("pb_user_group.test", "user_ids.*", "test-user-1"),
				),
			},
			{
				Config: testAccUserGroupConfig("tf-test-group-2", `["test-user-1", "test-user-3"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("pb_user_group.test", "user_ids.#", "2"),
					resource.TestCheckTypeSetElemAttr("pb_user_group.test", "user_ids.*", "test-user-1"),
					resource.TestCheckTypeSetElemAttr("pb_user_group.test", "user_ids.*", "test-user-3"),
				),
			},
		},
	})
}

func TestAccUserGroup_ImportState(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccUserGroupConfig("tf-test-group-import", `["test-user-1"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("pb_user_group.test", "user_group_id"),
				),
			},
			{
				ResourceName:      "pb_user_group.test",
				ImportState:       true,
				ImportStateId:     testAccUserGroupImportId,
				ImportStateVerify: true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					rs, ok := s.RootModule().Resources["pb_user_group.test"]
					if !ok {
						return "", fmt.Errorf("resource not found in state")
					}
					return rs.Primary.Attributes["user_group_id"], nil
				},
			},
		},
	})
}

var testAccUserGroupImportId string

func testAccUserGroupConfig(name, userIds string) string {
	return fmt.Sprintf(`
resource "pb_user_group" "test" {
  name     = %[1]q
  user_ids = %[2]s
}
`, name, userIds)
}
