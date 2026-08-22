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
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

const userGroupResourceName = "pb_user_group.test"

func TestAccUserGroup_basic(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")
	ids := testUserIDs(t, 2)

	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserGroupDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccUserGroupConfig_basic(rName, ids),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(userGroupResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue(userGroupResourceName,
						tfjsonpath.New("user_ids"), knownvalue.ListSizeExact(2)),
					statecheck.ExpectKnownValue(userGroupResourceName,
						tfjsonpath.New("id"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue(userGroupResourceName,
						tfjsonpath.New("user_group_id"), knownvalue.NotNull()),
				},
			},
			{
				ResourceName:      userGroupResourceName,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateIdFunc: testAccUserGroupImportID,
			},
		},
	})
}

// TestAccUserGroup_userIDs exercises the membership delta: the update endpoint
// takes add/remove operations rather than a replacement list, so a swap must
// produce one of each.
func TestAccUserGroup_userIDs(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")
	ids := testUserIDs(t, 3)

	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserGroupDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccUserGroupConfig_basic(rName, ids[:2]),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(userGroupResourceName,
						tfjsonpath.New("user_ids"), knownvalue.ListExact([]knownvalue.Check{
							knownvalue.StringExact(ids[0]),
							knownvalue.StringExact(ids[1]),
						})),
				},
			},
			{
				// Drops ids[1] and adds ids[2] — one remove, one add.
				Config: testAccUserGroupConfig_basic(rName, []string{ids[0], ids[2]}),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(userGroupResourceName,
						tfjsonpath.New("user_ids"), knownvalue.ListExact([]knownvalue.Check{
							knownvalue.StringExact(ids[0]),
							knownvalue.StringExact(ids[2]),
						})),
				},
			},
		},
	})
}

// TestAccUserGroup_disappears deletes the group behind Terraform's back; the next
// plan must propose recreating it rather than erroring.
func TestAccUserGroup_disappears(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")
	ids := testUserIDs(t, 2)

	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserGroupDestroy,
		Steps: []resource.TestStep{
			{
				Config:             testAccUserGroupConfig_basic(rName, ids),
				Check:              testAccCheckUserGroupDisappears(t, userGroupResourceName),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func testAccUserGroupConfig_basic(rName string, userIDs []string) string {
	return fmt.Sprintf(`
resource "pb_user_group" "test" {
  name     = %[1]q
  user_ids = %[2]s
}
`, rName, hclStringList(userIDs))
}

func testAccUserGroupImportID(s *terraform.State) (string, error) {
	rs, ok := s.RootModule().Resources[userGroupResourceName]
	if !ok {
		return "", fmt.Errorf("%s not found in state", userGroupResourceName)
	}
	return rs.Primary.Attributes["user_group_id"], nil
}

// testAccCheckUserGroupDisappears deletes the group out of band.
func testAccCheckUserGroupDisappears(t *testing.T, name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not found in state", name)
		}
		id := rs.Primary.Attributes["user_group_id"]
		c := userGroupClient{http: testAccClient(t)}
		if err := c.DeleteUserGroup(context.Background(), id); err != nil {
			return fmt.Errorf("deleting user group (%s) out of band: %w", id, err)
		}
		return nil
	}
}

// testAccCheckUserGroupDestroy asserts every group in state is gone from the API.
func testAccCheckUserGroupDestroy(s *terraform.State) error {
	var c *userGroupClient
	ctx := context.Background()

	for _, rs := range s.RootModule().Resources {
		if rs.Type != "pb_user_group" {
			continue
		}
		if c == nil {
			// Built lazily so a test with no managed groups needs no credentials.
			raw, err := testAccDestroyClient()
			if err != nil {
				return err
			}
			c = &userGroupClient{http: raw}
		}
		id := rs.Primary.Attributes["user_group_id"]
		_, err := c.GetUserGroup(ctx, id)
		if errors.Is(err, client.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking user group (%s) was destroyed: %w", id, err)
		}
		return fmt.Errorf("user group (%s) still exists", id)
	}
	return nil
}

// testAccDestroyClient mirrors testAccClient but returns an error rather than
// failing a *testing.T, since CheckDestroy has no test handle.
func testAccDestroyClient() (*client.Client, error) {
	ctx := context.Background()
	creds, err := ResolveCredentials(ctx, "", "", "", "", "")
	if err != nil {
		return nil, fmt.Errorf("resolving credentials: %w", err)
	}
	if creds.Endpoint == "" {
		creds.Endpoint = "https://api.sase.paloaltonetworks.com/seb-api"
	}
	if creds.AuthURL == "" {
		creds.AuthURL = "https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token"
	}
	token, err := client.FetchToken(ctx, creds.AuthURL, creds.ClientID, creds.ClientSecret, creds.TSGID)
	if err != nil {
		return nil, fmt.Errorf("minting token: %w", err)
	}
	return client.New(creds.Endpoint, token), nil
}

// TestAccUserGroup_rename covers the RequiresReplace path. The update endpoint
// carries only a membership delta and has no name field, so a rename must destroy
// and recreate rather than attempt an in-place update that would silently no-op.
func TestAccUserGroup_rename(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")
	rNameUpdated := acctest.RandomWithPrefix("tf-acc-test")
	ids := testUserIDs(t, 2)

	resource.ParallelTest(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckUserGroupDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccUserGroupConfig_basic(rName, ids),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(userGroupResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
				},
			},
			{
				Config: testAccUserGroupConfig_basic(rNameUpdated, ids),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(userGroupResourceName,
							plancheck.ResourceActionDestroyBeforeCreate),
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(userGroupResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rNameUpdated)),
					statecheck.ExpectKnownValue(userGroupResourceName,
						tfjsonpath.New("user_ids"), knownvalue.ListSizeExact(2)),
				},
			},
		},
	})
}
