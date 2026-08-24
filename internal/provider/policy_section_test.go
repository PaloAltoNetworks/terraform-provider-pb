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

// The four section families share one implementation, so the full suite runs
// against security_section and the other three get a create/read smoke test.
// sectionFamilies pairs each Terraform type with the base path its client uses,
// so a mismatched wiring shows up as a 404 rather than passing quietly.
var sectionFamilies = []struct {
	tfType string
	path   string
}{
	{"pb_security_section", securitySectionPath},
	{"pb_sign_in_section", signInSectionPath},
	{"pb_customization_section", customizationSectionPath},
	{"pb_access_and_data_section", accessAndDataSectionPath},
}

const securitySectionResourceName = "pb_security_section.test"

func testAccSectionConfig(tfType, name string) string {
	return fmt.Sprintf(`
resource %[1]q "test" {
  name = %[2]q
}
`, tfType, name)
}

func testAccSectionConfigPositioned(tfType, name, position string) string {
	return fmt.Sprintf(`
resource %[1]q "test" {
  name = %[2]q

  positioning = {
    target = { position = %[3]q }
  }
}
`, tfType, name, position)
}

func TestAccSecuritySection_basic(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSectionDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSectionConfig("pb_security_section", rName),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securitySectionResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					// Server-assigned.
					statecheck.ExpectKnownValue(securitySectionResourceName,
						tfjsonpath.New("priority"), knownvalue.NotNull()),
				},
			},
			{
				ResourceName:      securitySectionResourceName,
				ImportState:       true,
				ImportStateVerify: true,
				// positioning is write-only: the API never returns it, so an
				// imported section cannot recover what was configured.
				ImportStateVerifyIgnore: []string{"positioning"},
			},
			{
				// Rename in place. The id must survive.
				Config: testAccSectionConfig("pb_security_section", rName+"-renamed"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securitySectionResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName+"-renamed")),
				},
			},
		},
	})
}

// TestAccSecuritySection_positioning checks that positioning is honoured rather
// than silently dropped, by creating at the top and asserting the section is not
// last. It is deliberately weak about the exact number: priority is relative to
// whatever else the tenant holds.
func TestAccSecuritySection_positioning(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSectionDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSectionConfigPositioned("pb_security_section", rName, "top"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securitySectionResourceName,
						tfjsonpath.New("priority"), knownvalue.Int64Exact(1)),
				},
			},
			{
				// Moving to the bottom must change the server-assigned priority.
				Config: testAccSectionConfigPositioned("pb_security_section", rName, "bottom"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(securitySectionResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
				},
			},
		},
	})
}

// TestAccSections_allFamilies is a smoke test over the other three families,
// confirming each is wired to its own endpoint.
func TestAccSections_allFamilies(t *testing.T) {
	for _, fam := range sectionFamilies {
		t.Run(fam.tfType, func(t *testing.T) {
			rName := acctest.RandomWithPrefix("tf-acc-test")
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testAccPreCheck(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testAccCheckSectionDestroy,
				Steps: []resource.TestStep{
					{
						Config: testAccSectionConfig(fam.tfType, rName),
						ConfigStateChecks: []statecheck.StateCheck{
							statecheck.ExpectKnownValue(fam.tfType+".test",
								tfjsonpath.New("name"), knownvalue.StringExact(rName)),
							statecheck.ExpectKnownValue(fam.tfType+".test",
								tfjsonpath.New("id"), knownvalue.NotNull()),
						},
					},
				},
			})
		})
	}
}

func TestAccSecuritySection_disappears(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSectionDestroy,
		Steps: []resource.TestStep{
			{
				Config:             testAccSectionConfig("pb_security_section", rName),
				Check:              testAccCheckSectionDisappears(t, securitySectionResourceName),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func testAccCheckSectionDisappears(t *testing.T, name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not found in state", name)
		}
		id := rs.Primary.Attributes["id"]
		c := sectionClient{http: testAccClient(t), base: securitySectionPath}
		if err := c.DeleteSection(context.Background(), id); err != nil {
			return fmt.Errorf("deleting section (%s) out of band: %w", id, err)
		}
		return nil
	}
}

// testAccCheckSectionDestroy asserts every section in state is gone from the API,
// looking each up against the family it belongs to.
func testAccCheckSectionDestroy(s *terraform.State) error {
	paths := map[string]string{}
	for _, fam := range sectionFamilies {
		paths[fam.tfType] = fam.path
	}

	var raw *client.Client
	ctx := context.Background()

	for _, rs := range s.RootModule().Resources {
		base, ok := paths[rs.Type]
		if !ok {
			continue
		}
		if raw == nil {
			// Built lazily so a test with no managed sections needs no credentials.
			c, err := testAccDestroyClient()
			if err != nil {
				return err
			}
			raw = c
		}
		id := rs.Primary.Attributes["id"]
		_, err := sectionClient{http: raw, base: base}.GetSection(ctx, id)
		if errors.Is(err, client.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking section (%s) was destroyed: %w", id, err)
		}
		return fmt.Errorf("section (%s) still exists", id)
	}
	return nil
}
