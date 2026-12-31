// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/customapplication"
)

// TestMain parses -sweep and runs the registered sweepers.
func TestMain(m *testing.M) {
	resource.TestMain(m)
}

// No Dependencies: a custom application is not inside anything another
// sweeper removes. A policy rule that still references one would block its
// delete; that delete is logged and left for the next sweep, after the rule
// sweepers have run.
func init() {
	resource.AddTestSweepers(typeName, &resource.Sweeper{
		Name: typeName,
		F:    sweepCustomApplications,
	})
}

func sweepCustomApplications(string) error {
	ctx := context.Background()

	c, err := acctest.SweepClient()
	if err != nil {
		return err
	}

	apps, err := listCustomApplications(ctx, c)
	if err != nil {
		return fmt.Errorf("listing custom applications: %w", err)
	}

	api := customapplication.NewAPI(c)
	for _, app := range apps {
		// The prefix is what stops a sweep touching anything a person created.
		if !strings.HasPrefix(app.Name, acctest.NamePrefix) {
			continue
		}
		if err := api.Delete(ctx, app.Id); err != nil {
			log.Printf("[WARN] sweep: deleting custom application %s (%s): %s", app.Name, app.Id, err)
			continue
		}
		log.Printf("[INFO] sweep: deleted custom application %s (%s)", app.Name, app.Id)
	}
	return nil
}

type listedApplication struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

// listCustomApplications pages through GET /v1/applications/type/custom. The
// listing is the same paginated {data, pageInfo} shape as the policy listings
// acctest.SweepPolicy reads, but a different endpoint with no rule/section
// split, so it is read here. The client adds configurationVersion=draft, so
// apps created by the tests and not yet published are included.
func listCustomApplications(ctx context.Context, c *client.Client) ([]listedApplication, error) {
	var (
		apps   []listedApplication
		cursor string
	)
	for {
		query := url.Values{"limit": {"100"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}

		raw, err := c.Do(ctx, "GET", "/v1/applications/type/custom?"+query.Encode(), nil)
		if err != nil {
			return nil, err
		}

		var page struct {
			Data     []listedApplication `json:"data"`
			PageInfo struct {
				HasNextPage bool   `json:"hasNextPage"`
				Cursor      string `json:"cursor"`
			} `json:"pageInfo"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, err
		}
		apps = append(apps, page.Data...)

		if !page.PageInfo.HasNextPage || page.PageInfo.Cursor == "" {
			return apps, nil
		}
		cursor = page.PageInfo.Cursor
	}
}
