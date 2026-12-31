// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package user_test

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
)

// Users cannot be created through the API, so the tests read one the tenant already has.
func testUserID(t *testing.T) string {
	t.Helper()
	for _, id := range strings.Split(os.Getenv(acctest.EnvUserIDs), ",") {
		if id = strings.TrimSpace(id); id != "" {
			return id
		}
	}
	t.Skipf("%s needs at least one user id — skipping acceptance test", acctest.EnvUserIDs)
	return ""
}

// Looking the user up by the email read by id must land on the same user.
func TestAccUserDataSource_byIDAndEmail(t *testing.T) {
	id := testUserID(t)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "prismabrowser_user" "by_id" {
  id = %q
}

data "prismabrowser_user" "by_email" {
  email = data.prismabrowser_user.by_id.email
}
`, id),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.prismabrowser_user.by_id", tfjsonpath.New("email"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("data.prismabrowser_user.by_id", tfjsonpath.New("device_ids"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("data.prismabrowser_user.by_id", tfjsonpath.New("user_groups"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("data.prismabrowser_user.by_email", tfjsonpath.New("id"), knownvalue.StringExact(id)),
					statecheck.CompareValuePairs("data.prismabrowser_user.by_id", tfjsonpath.New("user_groups"), "data.prismabrowser_user.by_email", tfjsonpath.New("user_groups"), compare.ValuesSame()),
				},
			},
		},
	})
}

func TestAccUserDataSource_unknownEmail(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      fmt.Sprintf(`data "prismabrowser_user" "test" { email = "%s@example.invalid" }`, acctest.RandName()),
				ExpectError: regexp.MustCompile(`User not found`),
			},
		},
	})
}
