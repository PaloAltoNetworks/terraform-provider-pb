// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

func TestAccUserGroup_Create(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccUserGroupConfig("test-group-1", `["user1", "user2"]`),
				ConfigStateChecks: resource.ConfigStateChecks{
					statecheck.ExpectKnownValue("pb_user_group.test", tfjsonpath.New("name"), `test-group-1`),
					statecheck.ExpectKnownValue("pb_user_group.test", tfjsonpath.New("user_ids"), `["user1","user2"]`),
				},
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
				ConfigStateChecks: resource.ConfigStateChecks{
					statecheck.ExpectKnownValue("pb_user_group.test", tfjsonpath.New("user_ids"), `["user1"]`),
				},
			},
			{
				Config: testAccUserGroupConfig("test-group-2", `["user1", "user3"]`),
				ConfigStateChecks: resource.ConfigStateChecks{
					statecheck.ExpectKnownValue("pb_user_group.test", tfjsonpath.New("user_ids"), `["user1","user3"]`),
				},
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
