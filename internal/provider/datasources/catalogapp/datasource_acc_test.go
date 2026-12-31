// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package catalogapp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
)

// A catalog cannot be written to, so the tests read whichever application the
// tenant lists first instead of creating one.
func firstCatalogApp(t *testing.T) (id, name, catalogName string) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set")
	}
	acctest.PreCheck(t)

	raw, err := acctest.APIClient(t).Do(context.Background(), "GET", "/v1/applications/type/catalog?limit=1", nil)
	if err != nil {
		t.Fatalf("listing the catalog: %v", err)
	}
	var out struct {
		Data []struct {
			Id          string `json:"id"`
			Name        string `json:"name"`
			CatalogName string `json:"catalog_name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Data) == 0 {
		t.Fatalf("the catalog listing returned no application (decode error: %v)", err)
	}
	return out.Data[0].Id, out.Data[0].Name, out.Data[0].CatalogName
}

func TestAccCatalogAppDataSource_byID(t *testing.T) {
	id, _, catalogName := firstCatalogApp(t)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{{
			Config: fmt.Sprintf(`data "pb_catalog_app" "test" { id = %q }`, id),
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("data.pb_catalog_app.test", tfjsonpath.New("id"), knownvalue.StringExact(id)),
				statecheck.ExpectKnownValue("data.pb_catalog_app.test", tfjsonpath.New("catalog_name"), knownvalue.StringExact(catalogName)),
				statecheck.ExpectKnownValue("data.pb_catalog_app.test", tfjsonpath.New("catalog_attributes"), knownvalue.NotNull()),
			},
		}},
	})
}

// Looking up by name is how a practitioner gets an id without hard-coding it.
func TestAccCatalogAppDataSource_byName(t *testing.T) {
	id, name, catalogName := firstCatalogApp(t)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{{
			Config: fmt.Sprintf(`data "pb_catalog_app" "test" { name = %q }`, name),
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("data.pb_catalog_app.test", tfjsonpath.New("id"), knownvalue.StringExact(id)),
				statecheck.ExpectKnownValue("data.pb_catalog_app.test", tfjsonpath.New("catalog_name"), knownvalue.StringExact(catalogName)),
			},
		}},
	})
}

func TestAccCatalogAppDataSource_unknownID(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{{
			Config:      `data "pb_catalog_app" "test" { id = "0AP00000000000000000000000000" }`,
			ExpectError: regexp.MustCompile(`(?i)catalog application not found`),
		}},
	})
}

func TestAccCatalogAppDataSource_needsExactlyOneKey(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      `data "pb_catalog_app" "test" {}`,
				ExpectError: regexp.MustCompile(`(?i)exactly one of`),
			},
			{
				Config: `data "pb_catalog_app" "test" {
  id   = "0AP00000000000000000000000000"
  name = "x"
}`,
				ExpectError: regexp.MustCompile(`(?i)exactly one of`),
			},
		},
	})
}

// The reason the data source exists: its id goes into a rule, and the rule plans
// empty afterwards, so the id the data source returns is one the API accepts back.
func TestAccCatalogAppDataSource_composesIntoARule(t *testing.T) {
	_, appName, _ := firstCatalogApp(t)
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{{
			Config: fmt.Sprintf(`
data "pb_catalog_app" "test" {
  name = %[2]q
}

resource "pb_access_and_data_rule" "test" {
  name = %[1]q
  mode = "active"

  applications = {
    saas = {
      access_mode = "specific"
      specific    = { application_ids = [data.pb_catalog_app.test.id] }
    }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }

  access   = { action = "allow" }
  tracking = { log_level = "off" }

  data_controls = {
    camera = { action = "block" }
  }
}
`, name, appName),
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}
