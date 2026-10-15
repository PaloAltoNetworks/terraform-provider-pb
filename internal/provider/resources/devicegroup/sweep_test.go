// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/devicegroup"
)

func TestMain(m *testing.M) {
	resource.TestMain(m)
}

// tw54735Prefix covers the groups the probe scripts for this resource created by hand, which do not carry the acceptance prefix.
const tw54735Prefix = "tw54735-"

func init() {
	resource.AddTestSweepers(typeName, &resource.Sweeper{
		Name: typeName,
		F:    sweepGroups,
	})
}

// groupPage is one page of GET /v1/device-groups.
type groupPage struct {
	Data []struct {
		Id   string `json:"id"`
		Name string `json:"name"`
	} `json:"data"`
	PageInfo struct {
		HasNextPage bool    `json:"hasNextPage"`
		Cursor      *string `json:"cursor"`
	} `json:"pageInfo"`
}

// sweepGroups deletes the groups a run that died left behind. A failed delete is logged so one undeletable group does not strand the rest.
func sweepGroups(string) error {
	ctx := context.Background()

	c, err := acctest.SweepClient()
	if err != nil {
		return err
	}
	api := devicegroup.NewAPI(c)

	cursor := ""
	for page := 0; page < 100; page++ {
		q := url.Values{"limit": {"100"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		raw, err := c.Do(ctx, "GET", "/v1/device-groups?"+q.Encode(), nil)
		if err != nil {
			return fmt.Errorf("listing device groups: %w", err)
		}
		var got groupPage
		if err := json.Unmarshal(raw, &got); err != nil {
			return fmt.Errorf("decoding device groups: %w", err)
		}

		for _, g := range got.Data {
			if !strings.HasPrefix(g.Name, acctest.NamePrefix) && !strings.HasPrefix(g.Name, tw54735Prefix) {
				continue
			}
			if err := api.Delete(ctx, g.Id); err != nil {
				log.Printf("[WARN] sweep: deleting device group %s (%s): %s", g.Name, g.Id, err)
				continue
			}
			log.Printf("[INFO] sweep: deleted device group %s (%s)", g.Name, g.Id)
		}

		if !got.PageInfo.HasNextPage || got.PageInfo.Cursor == nil || *got.PageInfo.Cursor == "" {
			return nil
		}
		cursor = *got.PageInfo.Cursor
	}
	return fmt.Errorf("device groups listing did not end after 100 pages")
}
