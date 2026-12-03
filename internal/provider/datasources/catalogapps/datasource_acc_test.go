// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package catalogapps_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
)

// A catalog cannot be written to, so the tests search for whichever application
// the tenant lists first instead of creating one.
func firstCatalogApp(t *testing.T) (id, catalogName string) {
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
			CatalogName string `json:"catalog_name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Data) == 0 {
		t.Fatalf("the catalog listing returned no application (decode error: %v)", err)
	}
	return out.Data[0].Id, out.Data[0].CatalogName
}

// The application the catalog lists first must be among what its own name finds.
func TestAccCatalogAppsDataSource_search(t *testing.T) {
	id, catalogName := firstCatalogApp(t)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{{
			Config: fmt.Sprintf(`data "pb_catalog_apps" "test" { name = %q }`, catalogName),
			Check: func(s *terraform.State) error {
				attrs := s.RootModule().Resources["data.pb_catalog_apps.test"].Primary.Attributes
				for key, value := range attrs {
					if strings.HasPrefix(key, "data.") && strings.HasSuffix(key, ".id") && value == id {
						return nil
					}
				}
				return fmt.Errorf("searching for %q did not return application %s", catalogName, id)
			},
		}},
	})
}

// Nothing matching is an empty list, not an error.
func TestAccCatalogAppsDataSource_noMatch(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `data "pb_catalog_apps" "test" { name = "zzzz-no-such-catalog-application-zzzz" }`,
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("data.pb_catalog_apps.test", tfjsonpath.New("data"), knownvalue.ListSizeExact(0)),
			},
		}},
	})
}
